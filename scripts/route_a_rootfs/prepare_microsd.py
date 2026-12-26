#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Plan or prepare a Route A card. No mounts, firmware changes or downloads."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import uuid
import zlib

MIB = 1 << 20
ALIGN = 4 * MIB
TYPES = ("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
         "7C3457EF-0000-11AA-AA11-00306543ECAC")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def layout(size, root_size, guid):
    require(0 < size <= 1 << 41 and size % 512 == 0, "invalid SDXC size")
    require(root_size > 0 and root_size % ALIGN == 0, "root size must be a multiple of 4 MiB")
    require(guid.int, "zero partition GUID")
    parts = []
    start = ALIGN
    for name, length, kind in zip(("tb371fc-card", "ESP", "macos-root"),
                                  (1024 * MIB, 256 * MIB, root_size), TYPES):
        parts.append(dict(name=name, start=start // 512, sectors=length // 512,
                          type=kind, guid=str(guid if name == "macos-root" else uuid.uuid4()).upper()))
        start += length
    require(start <= size - 33 * 512, "root does not fit before backup GPT")
    return parts


def gpt(size, parts):
    last = size // 512 - 1
    disk = uuid.uuid4().bytes_le
    table = bytearray(16384)
    for i, p in enumerate(parts):
        struct.pack_into("<16s16sQQQ72s", table, 128 * i, uuid.UUID(p["type"]).bytes_le,
                         uuid.UUID(p["guid"]).bytes_le, p["start"], p["start"] + p["sectors"] - 1,
                         0, p["name"].encode("utf-16le"))

    def header(current, alternate, entries):
        data = bytearray(512)
        struct.pack_into("<8sIIIIQQQQ16sQIII", data, 0, b"EFI PART", 65536, 92, 0, 0,
                         current, alternate, 34, last - 33, disk, entries, 128, 128, zlib.crc32(table))
        struct.pack_into("<I", data, 16, zlib.crc32(data[:92]))
        return data

    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\2\0", 0xee, b"\xff" * 3, 1, last)
    mbr[510:] = b"\x55\xaa"
    return [(size - 33 * 512, table + header(last, 1, last - 32)),
            (0, mbr + header(1, last, 2) + table)]


def check_device(path, fd):
    info = os.fstat(fd)
    require(stat.S_ISBLK(info.st_mode) and path.parent == Path("/dev/disk/by-id") and
            path.is_symlink() and path.stat().st_rdev == info.st_rdev, "use a stable whole-disk by-id link")
    node = Path(f"/sys/dev/block/{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}").resolve(strict=True)
    require(not (node / "partition").exists() and (node / "removable").read_text().strip() == "1",
            "refusing fixed disk or partition")
    require(path.name.startswith(("usb-", "mmc-")), "only USB/MMC readers are supported")
    require((node / "queue/logical_block_size").read_text().strip() == "512", "need 512-byte sectors")
    size = struct.unpack("=Q", fcntl.ioctl(fd, 0x80081272, bytes(8)))[0]  # BLKGETSIZE64
    require(240_000_000_000 <= size <= 260_000_000_000, "expected nominal 256 GB card")
    mounted = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    for dev in [node, *(p.parent for p in node.glob("*/partition"))]:
        require((dev / "dev").read_text().strip() not in mounted and not any((dev / "holders").iterdir()),
                "mounted or in-use disk")
    return size


def write_at(fd, offset, data):
    require(os.pwrite(fd, data, offset) == len(data), "short write")


def deploy(fd, size, parts, root, scratch, sparse):
    metadata = gpt(size, parts)
    sources = []
    for part, tool, flags in zip(parts[:2], ("mkfs.exfat", "mkfs.fat"),
                                  (["-L", "TB371FC"], ["-F", "32", "-n", "ESP"])):
        path = scratch / part["name"]
        with path.open("xb") as stream:
            stream.truncate(part["sectors"] * 512)
        subprocess.run([tool, *flags, path], check=True, stdout=subprocess.DEVNULL)
        sources.append(path)
    digests = []
    for part, source in zip(parts, sources + [root]):
        offset = part["start"] * 512
        length = part["sectors"] * 512
        digest = hashlib.sha256()
        with source.open("rb") as stream:
            for pos in range(0, length, MIB):
                data = stream.read(MIB)
                require(len(data) == MIB, "short input")
                digest.update(data)
                if not sparse or data.count(0) != MIB:
                    write_at(fd, offset + pos, data)
            require(not stream.read(1), "input grew")
        digests.append(digest.hexdigest())
    for offset, data in metadata:
        write_at(fd, offset, data)
    os.fsync(fd)
    for offset, data in metadata:
        require(os.pread(fd, len(data), offset) == data, "GPT readback failed")
    for part, expected in zip(parts, digests):
        digest = hashlib.sha256()
        for pos in range(0, part["sectors"] * 512, MIB):
            digest.update(os.pread(fd, MIB, part["start"] * 512 + pos))
        require(digest.hexdigest() == expected, "readback failed: " + part["name"])
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--image", type=Path, help="new sparse image only")
    target.add_argument("--device", type=Path, help="removable 256 GB /dev/disk/by-id/... only")
    parser.add_argument("--size-bytes", type=int, help="image capacity, default 256 GiB")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--root", type=Path, help="owner APFS raw image, exactly the signed length")
    source.add_argument("--fixture", action="store_true", help="image only, synthetic 4 MiB test extent")
    parser.add_argument("--part-guid", type=uuid.UUID, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--dry-run", action="store_true", help="plan only (default)")
    action.add_argument("--apply", action="store_true", help="create image or overwrite confirmed card")
    parser.add_argument("--confirm", help="physical media only: ERASE:<by-id basename>:<size in bytes>")
    args = parser.parse_args()
    require(not args.device or (args.size_bytes is None and not args.fixture),
            "device capacity must be probed and fixture data is forbidden")
    root_size = ALIGN
    if args.root:
        require(args.root.is_file() and not args.root.is_symlink(), "need a regular raw image")
        root_size = args.root.stat().st_size
        with args.root.open("rb") as src:
            src.seek(32)
            require(src.read(4) == b"NXSB" and src.read(4) == struct.pack("<I", 4096) and
                    int.from_bytes(src.read(8), "little") * 4096 == root_size, "unexpected APFS geometry")
    with contextlib.ExitStack() as stack:
        if args.device:
            require(args.device.parent == Path("/dev/disk/by-id") and args.device.is_symlink(),
                    "need /dev/disk/by-id removable disk link")
            flags = os.O_RDWR | os.O_EXCL if args.apply else os.O_RDONLY
            fd = os.open(args.device, flags)
            stack.callback(os.close, fd)
            size = check_device(args.device, fd)
            if args.apply:
                require(args.confirm == f"ERASE:{args.device.name}:{size}", "incorrect erase confirmation")
        else:
            size = args.size_bytes if args.size_bytes is not None else 256 << 30
            require(not args.image.exists() and not args.image.is_symlink(), "refusing existing image")
        parts = layout(size, root_size, args.part_guid)
        result = dict(target=str(args.device or args.image), size=size, partitions=parts,
                      dry_run=not args.apply, fixture=args.fixture)
        if args.apply:
            scratch = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            root = args.root
            if args.fixture:
                root = scratch / "fixture"
                with root.open("xb") as stream:
                    stream.write(b"SDCC2-BEGIN")
                    stream.seek(ALIGN - 512)
                    stream.write(b"SDCC2-END")
                    stream.truncate(ALIGN)
            if args.image:
                fd = os.open(args.image, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                stack.callback(os.close, fd)
                os.ftruncate(fd, size)
            result["sha256"] = deploy(fd, size, parts, root, scratch, args.image is not None)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
