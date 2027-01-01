#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""macOS's Data volume for the card: `pack` makes it in the size of the partition, `write` puts it there. This empties the volume.

The kernel (data_disk.cpp) uses the partition that is named tb371fc-macos-data and has the type APFS when a container is on it, and never
formats one. The archive is the data.tar that make_launchd_root.py leaves beside the root. A pack holds the blocks that apfs-tool wrote, also
those that are zero: the partition can hold something else there.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile

NAME, MAGIC, BLOCK = "tb371fc-macos-data", b"TBCARD01", 4096


def extents(descriptor, size):
    """What the sparse image holds: (first byte, bytes), in whole blocks."""
    at = 0
    while at < size:
        try:
            first = os.lseek(descriptor, at, os.SEEK_DATA) // BLOCK * BLOCK
        except OSError:     # only a hole is left
            return
        at = min(-(-os.lseek(descriptor, first, os.SEEK_HOLE) // BLOCK) * BLOCK, size)
        yield first, at - first


def pack(tool, archive, size, output):
    size -= size % BLOCK
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        image = Path(scratch) / "data.raw"
        for command in (("create", str(size), "-n", "Data", "-r", "data", "-i"), ("untar", archive, "/"), ("verify",)):
            done = subprocess.run([tool, image, *command], capture_output=True, check=False)
            if done.returncode:
                raise SystemExit(f"apfs-tool {command[0]} failed: {done.stderr.decode()}")
        with image.open("rb") as raw, output.open("wb") as out:
            parts = list(extents(raw.fileno(), size))
            out.write(MAGIC + struct.pack("<2Q", size, len(parts)) + b"".join(struct.pack("<2Q", *part) for part in parts))
            for first, count in parts:
                raw.seek(first)
                while count:
                    data = raw.read(min(count, 1 << 20))
                    out.write(data)
                    count -= len(data)
    return size, parts


def write(source, target, offset, room):
    """The first block last: until then the kernel sees no container and leaves the partition alone."""
    with source.open("rb") as raw, open(target, "r+b", buffering=0) as out:
        if raw.read(8) != MAGIC:
            raise SystemExit("this is not a pack")
        size, count = struct.unpack("<2Q", raw.read(16))
        parts = [struct.unpack("<2Q", raw.read(16)) for _ in range(count)]
        if size > room or not parts or parts[0][0] or any(first + length > size for first, length in parts):
            raise SystemExit("the pack does not fit this partition")
        out.seek(offset)
        out.write(bytes(BLOCK))
        head = None
        for first, length in parts:
            out.seek(offset + first)
            while length:
                data = raw.read(min(length, 1 << 20))
                if not data:
                    raise SystemExit("the pack is cut off")
                length -= len(data)
                if head is None:
                    head, data = data[:BLOCK], bytes(BLOCK) + data[BLOCK:]
                out.write(data)
        os.fsync(out.fileno())
        out.seek(offset)
        out.write(head)
        os.fsync(out.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    one = sub.add_parser("pack")
    one.add_argument("--tool", type=Path, required=True, help="apfs-tool")
    one.add_argument("--archive", type=Path, required=True, help="data.tar")
    one.add_argument("--bytes", type=int, required=True, help="size of the partition")
    one.add_argument("--output", type=Path, required=True)
    two = sub.add_parser("write")
    two.add_argument("--pack", type=Path, required=True)
    where = two.add_mutually_exclusive_group(required=True)
    where.add_argument("--partition", type=Path, help=f"block device whose partition name is {NAME}")
    where.add_argument("--image", type=Path, help="image of a card, with --offset and --bytes")
    two.add_argument("--offset", type=int, default=0)
    two.add_argument("--bytes", type=int, default=0)
    args = parser.parse_args()
    if args.action == "pack":
        size, parts = pack(args.tool, args.archive, args.bytes, args.output)
        print(f"{size} bytes, {len(parts)} extents, {sum(count for _, count in parts)} bytes used")
        return
    if args.image:
        write(args.pack, args.image, args.offset, args.bytes)
    else:
        device = args.partition.resolve()
        facts = dict(line.split("=", 1) for line in Path(f"/sys/class/block/{device.name}/uevent").read_text().splitlines())
        if facts.get("PARTNAME") != NAME:
            raise SystemExit(f"{device} is not the partition {NAME}")
        write(args.pack, device, 0, int(Path(f"/sys/class/block/{device.name}/size").read_text()) * 512)
    print("written")


if __name__ == "__main__":
    main()
