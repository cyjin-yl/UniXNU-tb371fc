#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Cut Apple's dyld shared cache down to what a few programs load, so it fits a RAM disk root.

Every library of an installed macOS is in the cache only; the restore RAM disk has files for some of them.
The cache of the pinned build is 7.2 GB. Taking a library out of it again would mean undoing dyld's work on
it (shared GOTs, selectors, stubs). Here everything keeps its address and offset, and the parts of images
that the chosen programs do not load become holes. A hole costs nothing in a tmpfs or APFS file.

  cut   Works in place on a private copy of the original cache. It reads which images the programs load
        (a delayed dependency gets its header and data, but no code), punches holes for the rest, takes the
        emptied data pages out of the slide info, and corrects the page hashes. The result is still a valid
        input for "sosetta cache-translate", which lowers the code of the kept images.
  seal  Takes sosetta's output and the other cut files, drops the symbol names, and gives each file an
        ad-hoc CodeDirectory with 4 KiB pages for our kernel. It reports the code hashes for the trust cache.

An image outside the list is missing: its header is a hole too, so dyld cannot load it. This is a means for
bring-up, not a complete cache. The files are Apple's; keep them outside the repository and private.
"""
import argparse
import bisect
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

MAIN = "dyld_shared_cache_arm64e"
LOADS = {0xc: 0, 0x80000018: 1, 0x8000001f: 2, 0x80000023: 4}  # the dylib_use_command flag each stands for
USE_COMMAND, DELAYED = 0x1a741800, 8
PAGE, SLIDE_PAGE, NO_REBASE = 0x1000, 0x4000, 0xffff
ZERO_HASH = {size: hashlib.sha256(bytes(size)).digest() for size in (PAGE, SLIDE_PAGE)}
FUNCTION_STARTS, DATA_IN_CODE, EXPORTS, SYMTAB, DYSYMTAB = 0x26, 0x29, 0x80000033, 2, 0xb
LAZY_LOAD = 0x3a


def commands(data, at=0):
    count, size = struct.unpack_from("<2I", data, at + 16)
    offset = at + 32
    for _ in range(count):
        command, length = struct.unpack_from("<2I", data, offset)
        yield command, data[offset:offset + length]
        offset += length


def dependencies(found):
    """(install name, dylib_use_command flags) of every library in a list of load commands."""
    for command, data in found:
        if command in LOADS:
            name, marker = struct.unpack_from("<2I", data, 8)
            use = marker == USE_COMMAND and name >= 28
            yield data[name:].split(b"\0")[0].decode(), struct.unpack_from("<I", data, 24)[0] if use else LOADS[command]


def lazy_library(data):
    """The library of one LC_LAZY_LOAD_DYLIB_INFO: a header that starts with its own size, then the path."""
    return data[struct.unpack_from("<I", data)[0]:].split(b"\0")[0].decode()


class Cache:
    """The files of one split cache. A file of `newer` stands in front of the same file of `directory`."""

    def __init__(self, directory, newer=None, write=False):
        self.files, self.paths, self.regions, self.slides = {}, {}, [], []
        self.write = write
        roots = [Path(p) for p in (newer, directory) if p]
        main = self._open(roots, MAIN)
        offset, count = struct.unpack_from("<2I", main, 0x188)
        for i in range(count):
            self._open(roots, MAIN + main[offset + 56 * i + 24:offset + 56 * i + 56].split(b"\0")[0].decode())
        for name, data in self.files.items():
            offset, count = struct.unpack_from("<2I", data, 0x138)
            for i in range(count):
                address, size, at, slide, slide_size = struct.unpack_from("<5Q", data, offset + 56 * i)
                self.regions.append((address, size, at, name))
                if slide_size:
                    self.slides.append((address, size, name, slide))
        self.regions.sort()
        offset, count = struct.unpack_from("<2I", main, 0x1c0)
        self.images = {}
        for i in range(count):
            address, _, _, at, _ = struct.unpack_from("<3Q2I", main, offset + 32 * i)
            self.images.setdefault(main[at:main.find(b"\0", at)].decode(), address)
        self.alias = {}

    def _open(self, roots, name):
        path = next(root / name for root in roots if (root / name).is_file())
        with open(path, "r+b" if self.write else "rb") as stream:
            self.files[name] = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE if self.write else mmap.ACCESS_READ)
        self.paths[name] = path
        return self.files[name]

    def locate(self, address):
        region = self.regions[bisect.bisect(self.regions, (address, 1 << 64)) - 1]
        if not region[0] <= address < region[0] + region[1]:
            raise SystemExit(f"{address:#x} is in no mapping of the cache")
        return region[3], address - region[0] + region[2]

    def commands(self, image):
        name, at = self.locate(self.images[image])
        return list(commands(self.files[name], at))

    def header_bytes(self, image):
        name, at = self.locate(self.images[image])
        return 32 + struct.unpack_from("<I", self.files[name], at + 20)[0]

    def segments(self, image):
        for command, data in self.commands(image):
            if command == 0x19:
                yield data[8:24].rstrip(b"\0").decode(), *struct.unpack_from("<4Q", data, 24)

    def lazy_libraries(self, image):
        """Libraries that the image loads at the first call of one of their functions. No load command of the usual
        kind names them, and in the cache such a call goes straight into the library."""
        found = [struct.unpack_from("<2I", data, 8) for command, data in self.commands(image) if command == LAZY_LOAD]
        if found:
            address, _, offset, _ = next(rest for name, *rest in self.segments(image) if name == "__LINKEDIT")
            for start, size in found:
                file, at = self.locate(address + start - offset)
                yield lazy_library(self.files[file][at:at + size])

    def resolve(self, name):
        """The image behind an install name; the cache may list it under its long path."""
        if name in self.images:
            return name
        if not self.alias:
            for image in self.images:
                for command, data in self.commands(image):
                    if command == 0xd:
                        self.alias[data[struct.unpack_from("<I", data, 8)[0]:].split(b"\0")[0].decode()] = image
                parts = image.split("/")
                if len(parts) > 3 and parts[-3] == "Versions":
                    self.alias.setdefault("/".join(parts[:-3] + parts[-1:]), image)
        return self.alias.get(name)

    def closure(self, names, delayed, without=()):
        seen, waiting, missing = set(), list(names), set()
        while waiting:
            name = waiting.pop()
            image = self.resolve(name)
            if image is None:
                missing.add(name)
            elif image not in seen:
                seen.add(image)
                waiting += [library for library, use in dependencies(self.commands(image)) if delayed or not use & DELAYED]
                waiting += [library for library in self.lazy_libraries(image) if library not in without]
        return seen, missing


def merged(ranges):
    result = []
    for start, end in sorted(ranges):
        if result and start <= result[-1][1]:
            result[-1][1] = max(end, result[-1][1])
        else:
            result.append([start, end])
    return result


def subtract(ranges, kept):
    """The parts of merged `ranges` that touch none of the merged `kept`."""
    result, starts = [], [start for start, _ in kept]
    for start, end in ranges:
        at = max(bisect.bisect(starts, start) - 1, 0)
        while at < len(kept) and kept[at][0] < end:
            low, high = kept[at]
            if high > start:
                if low > start:
                    result.append((start, low))
                start = max(start, high)
            at += 1
        if start < end:
            result.append((start, end))
    return result


def whole(ranges, size):
    for start, end in ranges:
        start, end = (start + size - 1) // size * size, end // size * size
        if start < end:
            yield start, end


def punch(path, ranges):
    """Return the storage of whole pages; they read as zeros from then on."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    with open(path, "r+b") as stream:
        for start, end in ranges:
            if libc.fallocate(stream.fileno(), 3, start, end - start):  # PUNCH_HOLE | KEEP_SIZE
                raise OSError(ctypes.get_errno(), f"cannot punch a hole in {path}")


def link_data(found, wanted):
    """File ranges of the wanted kinds of link-edit data of one image."""
    for command, data in found:
        if command in wanted and command in (FUNCTION_STARTS, DATA_IN_CODE, EXPORTS):
            offset, size = struct.unpack_from("<2I", data, 8)
            yield offset, offset + size
        elif command == SYMTAB and SYMTAB in wanted:
            symbols, count, strings, size = struct.unpack_from("<4I", data, 8)
            yield symbols, symbols + 16 * count
            yield strings, strings + size
        elif command == DYSYMTAB and SYMTAB in wanted:
            offset, count = struct.unpack_from("<2I", data, 56)
            yield offset, offset + 4 * count


def directory_at(data):
    """(offset of the CodeDirectory, its 11 fixed fields) of a cache file."""
    offset, = struct.unpack_from("<Q", data, 0x28)
    magic, _, count = struct.unpack_from(">3I", data, offset)
    slot, blob = struct.unpack_from(">2I", data, offset + 12)
    if magic != 0xfade0cc0 or not count or slot:
        raise SystemExit("a cache file has no plain signature")
    at = offset + blob
    fields = struct.unpack_from(">9I4B", data, at)
    if fields[0] != 0xfade0c02 or fields[9:11] != (32, 2) or fields[8] != offset:
        raise SystemExit("a cache file has another CodeDirectory than expected")
    return at, fields


def linkedit_file(cache, image):
    address = next(vm for name, vm, *_ in cache.segments(image) if name == "__LINKEDIT")
    return cache.locate(address)[0]


def cut(args):
    cache = Cache(args.cache, write=True)
    wanted = list(args.image)
    for program in args.program:
        from make_launchd_root import thin
        data = thin(program.read_bytes())
        if data[:4] == b"\xcf\xfa\xed\xfe":
            wanted += [name for name, use in dependencies(commands(data)) if not use & DELAYED]
    # The cache builder puts a copy of objc_msgSend in each code region and binds the images there to it. Nothing
    # names the copies as a dependency.
    wanted += [name for name in cache.images if name.startswith("/usr/lib/objc/libobjcMsgSend")]
    keep, missing = cache.closure(wanted, False, args.without_lazy)
    known, _ = cache.closure(wanted, True, args.without_lazy)
    delayed = known - keep
    drop, linkedit_kept, linkedit_all = [], {}, {}
    for image in cache.images:
        found = cache.commands(image)
        linkedit = linkedit_file(cache, image)
        everything = {FUNCTION_STARTS, DATA_IN_CODE, EXPORTS, SYMTAB}
        linkedit_all.setdefault(linkedit, []).extend(link_data(found, everything))
        # Sosetta reads these two of every image, because every image can border a kept one.
        few = everything if image in keep else {FUNCTION_STARTS, DATA_IN_CODE} | ({EXPORTS} if image in delayed else set())
        linkedit_kept.setdefault(linkedit, []).extend(link_data(found, few))
        if image in keep:
            continue
        base = cache.images[image]
        head = (base + cache.header_bytes(image) + PAGE - 1) // PAGE * PAGE
        for name, address, size, _, _ in cache.segments(image):
            if name == "__TEXT":
                if size > head - base:
                    drop.append((head, address + size))
            elif name not in ("__LINKEDIT", "__OBJC_RO") and image in cache.images and image not in delayed and size:
                drop.append((address, address + size))
    drop = merged(drop)
    # Segments can share a page. What a kept image owns stays, whatever else is there.
    kept = merged((address, address + size) for image in keep | delayed for name, address, size, _, _ in cache.segments(image)
                  if size and name != "__LINKEDIT" and not (image in delayed and name == "__TEXT"))
    drop = subtract(drop, kept)
    holes = {name: [] for name in cache.files}
    data_regions = {(address, name): slide for address, _, name, slide in cache.slides}
    for start, end in drop:
        while start < end:  # a merged range can cross mappings
            region = cache.regions[bisect.bisect(cache.regions, (start, 1 << 64)) - 1]
            stop = min(end, region[0] + region[1])
            if stop <= start:
                break
            at = start - region[0] + region[2]
            slide = data_regions.get((region[0], region[3]))
            size = PAGE if slide is None else SLIDE_PAGE
            for low, high in whole([(at, at + stop - start)], size):
                holes[region[3]].append((low, high))
                if slide is not None:
                    data = cache.files[region[3]]
                    version, page, count = struct.unpack_from("<3I", data, slide)
                    if (version, page) != (5, SLIDE_PAGE):
                        raise SystemExit("unexpected slide info")
                    first = (low - region[2]) // SLIDE_PAGE
                    for index in range(first, min(first + (high - low) // SLIDE_PAGE, count)):
                        struct.pack_into("<H", data, slide + 24 + 2 * index, NO_REBASE)
            start = stop
    for name, ranges in linkedit_all.items():
        holes[name] += whole(subtract(merged(ranges), merged(linkedit_kept[name])), PAGE)
    for name, data in cache.files.items():
        punch(cache.paths[name], holes[name])
        at, fields = directory_at(data)
        table, count = at + fields[4], fields[7]
        dirty = set()
        for low, high in holes[name]:
            dirty.update(range(low // SLIDE_PAGE, (high + SLIDE_PAGE - 1) // SLIDE_PAGE))
        for _, size, owner, slide in cache.slides:
            if owner == name:
                last = slide + 24 + 2 * struct.unpack_from("<I", data, slide + 8)[0]
                dirty.update(range(slide // SLIDE_PAGE, last // SLIDE_PAGE + 1))
        data.flush()
        with open(cache.paths[name], "rb") as stream:  # a mapped read of a hole gives it storage again in a tmpfs
            for page in sorted(dirty):
                if page < count:
                    part = os.pread(stream.fileno(), min(SLIDE_PAGE, fields[8] - page * SLIDE_PAGE), page * SLIDE_PAGE)
                    data[table + 32 * page:table + 32 * page + 32] = hashlib.sha256(part).digest()
        data.flush()
    plan = {"schema": "route-a-trimmed-dyld-cache-plan-v1", "programs": [str(p) for p in args.program],
            "images": sorted(keep), "delayed_images": sorted(delayed), "not_in_cache": sorted(missing),
            "cache_images": len(cache.images),
            "stored_bytes": sum(os.stat(path).st_blocks * 512 for path in cache.paths.values())}
    args.plan.write_text(json.dumps(plan, indent=1) + "\n")
    print(json.dumps({**plan, "images": len(keep), "delayed_images": len(delayed), "programs": len(args.program)}, indent=1))


def signature(data, limit, identifier):
    """An ad-hoc signature with 4 KiB pages over an open file. A hole is hashed like any page."""
    count = (limit + PAGE - 1) // PAGE
    # Version 0x20400 with no special slots, like the original.
    fixed, name = 88, identifier + b"\0"
    table = fixed + len(name)
    slots = bytearray()
    zero = bytes(PAGE)
    for offset in range(0, limit, PAGE):
        page = os.pread(data, min(PAGE, limit - offset), offset)
        slots += ZERO_HASH[PAGE] if page == zero else hashlib.sha256(page).digest()
    directory = struct.pack(">9I4BI", 0xfade0c02, table + len(slots), 0x20400, 2, table, fixed, 0, count, limit,
                            32, 2, 0, 12, 0)
    directory += struct.pack(">3IQ3Q", 0, 0, 0, 0, 0, limit, 0) + name + slots
    blob = struct.pack(">5I", 0xfade0cc0, 20 + len(directory), 1, 0, 20) + directory
    return blob, hashlib.sha256(directory).digest()[:20].hex()


def seal(args):
    plan = json.loads(args.plan.read_text())
    cache = Cache(args.cache, newer=args.translated)
    present = set(plan["images"]) | set(plan["delayed_images"])
    exports, all_link, drop = {}, {}, []
    for image, base in cache.images.items():
        found, linkedit = cache.commands(image), linkedit_file(cache, image)
        all_link.setdefault(linkedit, []).extend(link_data(found, {FUNCTION_STARTS, DATA_IN_CODE, EXPORTS, SYMTAB}))
        if image in present:
            exports.setdefault(linkedit, []).extend(link_data(found, {EXPORTS}))
        else:
            drop.append((base, base + cache.header_bytes(image)))
    kept = merged((address, address + size) for image in present for name, address, size, _, _ in cache.segments(image)
                  if size and name != "__LINKEDIT")
    clear = {name: list(subtract(merged(ranges), merged(exports.get(name, [])))) for name, ranges in all_link.items()}
    for start, end in subtract(merged(drop), kept):
        name, at = cache.locate(start)
        clear.setdefault(name, []).append((at, at + end - start))
    # The patch table serves only a file on disk that replaces an image of the cache.
    address, size = struct.unpack_from("<2Q", cache.files[MAIN], 0x98)
    name, at = cache.locate(address)
    clear.setdefault(name, []).append((at, at + size))
    args.output.mkdir(mode=0o700)
    report = []
    for name, source in cache.files.items():
        limit, = struct.unpack_from("<Q", source, 0x28)
        target = args.output / name
        with open(target, "w+b") as stream:
            stream.truncate(limit)
            with open(cache.paths[name], "rb") as original:  # copy the data, keep the holes
                at = 0
                while at < limit:
                    try:
                        at = os.lseek(original.fileno(), at, os.SEEK_DATA)
                    except OSError:
                        break
                    end = min(os.lseek(original.fileno(), at, os.SEEK_HOLE), limit)
                    while at < end:
                        part = os.pread(original.fileno(), min(1 << 20, end - at), at)
                        for offset in range(0, len(part), PAGE):
                            if any(part[offset:offset + PAGE]):
                                os.pwrite(stream.fileno(), part[offset:offset + PAGE], at + offset)
                        at += len(part)
        with open(target, "r+b") as stream:
            data = mmap.mmap(stream.fileno(), 0)
            for start, end in merged(clear.get(name, [])):
                low, high = min(-(-start // PAGE) * PAGE, end), max(end // PAGE * PAGE, start)
                if low >= high:
                    data[start:end] = bytes(end - start)
                    continue
                data[start:low], data[high:end] = bytes(low - start), bytes(end - high)
            data.flush()
            punch(target, whole(merged(clear.get(name, [])), PAGE))
            size = 20 + 88 + len(name) + 32 + 32 * -(-limit // PAGE)
            size = (size + SLIDE_PAGE - 1) // SLIDE_PAGE * SLIDE_PAGE
            struct.pack_into("<Q", data, 0x30, size)
            data.close()
            blob, cdhash = signature(stream.fileno(), limit, b"org.route-a." + name.encode())
            stream.seek(limit)
            stream.write(blob + bytes(size - len(blob)))
        report.append({"file": name, "bytes": limit + size, "stored_bytes": os.stat(target).st_blocks * 512, "cdhash": cdhash,
                       "translated": bool(args.translated) and cache.paths[name].parent == Path(args.translated)})
    value = {"schema": "route-a-trimmed-dyld-cache-v1", "apple_files": True, "private": True, "complete": False,
             "images": plan["images"], "delayed_images": plan["delayed_images"], "files": report,
             "stored_bytes": sum(f["stored_bytes"] for f in report)}
    args.report.write_text(json.dumps(value, indent=1) + "\n")
    print(json.dumps({"files": len(report), "stored_bytes": value["stored_bytes"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    one = modes.add_parser("cut")
    one.add_argument("--cache", type=Path, required=True, help="a private copy of the original cache; it is changed")
    one.add_argument("--program", type=Path, action="append", default=[], help="a program or bundle that will run")
    one.add_argument("--image", action="append", default=[], help="an image that a program opens at run time")
    one.add_argument("--without-lazy", action="append", default=[], metavar="IMAGE",
                     help="do not keep this library, which images only load at a first call; that call then crashes")
    one.add_argument("--plan", type=Path, required=True)
    two = modes.add_parser("seal")
    two.add_argument("--cache", type=Path, required=True, help="the cut cache")
    two.add_argument("--translated", type=Path, help="output directory of sosetta cache-translate")
    two.add_argument("--plan", type=Path, required=True)
    two.add_argument("--output", type=Path, required=True)
    two.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    {"cut": cut, "seal": seal}[args.mode](args)


if __name__ == "__main__":
    main()
