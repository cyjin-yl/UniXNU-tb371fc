#!/usr/bin/env python3
"""Put a macOS root image on the card's exFAT or FAT file system as one run of sectors.

The kernel takes the root as first sector and length on the card, so the file
must have no gaps. Needs root (FIBMAP). Linux only. FAT files end at 4 GiB.
"""
import argparse
import fcntl
import hashlib
import os
import struct
import sys

FIBMAP, FIGETBSZ, BLKFLSBUF = 1, 2, 0x1261


def run(path):
    """(first byte on the volume, length) of the first piece of a file, the whole file when it has no gaps."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        block = struct.unpack("i", fcntl.ioctl(f, FIGETBSZ, b"\0" * 4))[0]
        first = None
        for i in range((size + block - 1) // block):
            at = struct.unpack("i", fcntl.ioctl(f, FIBMAP, struct.pack("i", i)))[0]
            first = at if first is None else first
            if not at or at != first + i:
                return first * block, i * block
    return first * block, size


def allocate(name, length, write, run=run):
    """Make the file without gaps; what was tried in vain is removed at the end.

    Linux shows no place on the card for sectors that were reserved but never
    written (exFAT's valid length), so the data has to be there before the look."""
    vain = []
    try:
        while True:
            with open(name, "xb") as f:
                os.posix_fallocate(f.fileno(), 0, length)
                write(f)
            os.sync()
            found = run(name)
            if found[1] >= length:
                return found
            if not found[1]:
                raise OSError("the file system does not tell where the file is")
            # Keep only the piece that was too short taken: the next try starts behind it,
            # and the rest of the card stays free for it.
            vain.append(f"{name}.{len(vain)}.vain")
            os.rename(name, vain[-1])
            os.truncate(vain[-1], found[1])
            os.sync()
    except OSError as error:
        if os.path.exists(name):
            os.unlink(name)
        raise SystemExit(f"no free run of {length} bytes: {error}")
    finally:
        for old in vain:
            os.unlink(old)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("image", help="the root image")
    p.add_argument("target", help="file on the card, for example disks/macos-desktop.img")
    p.add_argument("--replace", action="store_true", help="remove an older root of that name first")
    a = p.parse_args()
    total = os.path.getsize(a.image)
    if not total or total % 4096:
        sys.exit("the image is empty or not a multiple of 4096 bytes")
    if os.path.exists(a.target):
        if not a.replace:
            sys.exit(f"already there: {a.target}")
        os.unlink(a.target)
        os.sync()
    digest = None

    def write(f):
        nonlocal digest
        digest = hashlib.sha256()
        with open(a.image, "rb") as source:
            while data := source.read(4 << 20):
                f.write(data)
                digest.update(data)
        f.flush()
        os.fsync(f.fileno())
    first, _ = allocate(a.target, total, write)
    # What counts is the range on the device, as the kernel will read it.
    dev = os.stat(a.target).st_dev
    base = f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}"
    start = int(open(base + "/start").read()) if os.path.exists(base + "/start") else 0
    check = hashlib.sha256()
    with open("/dev/block/%d:%d" % (os.major(dev), os.minor(dev))
              if os.path.exists("/dev/block") else
              "/dev/" + os.path.basename(os.path.realpath(base)), "rb") as disk:
        os.sync()
        fcntl.ioctl(disk, BLKFLSBUF)
        disk.seek(first)
        left = total
        while left:
            data = disk.read(min(left, 4 << 20))
            if not data:
                break
            check.update(data)
            left -= len(data)
    if check.digest() != digest.digest():
        sys.exit("the sectors on the card do not hold the image")
    print(f"lba={start + first // 512} sectors={total // 512} "
          f"sha256={digest.hexdigest()}")


if __name__ == "__main__":
    main()
