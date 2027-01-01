#!/usr/bin/env python3
"""Put a macOS root image on a FAT file system as one range of sectors.

The kernel takes the root as first sector and length on the card. FAT files end
at 4 GiB, so a larger image becomes several files NAME, NAME.2, NAME.3 ... that
lie one behind the other. Needs root (FIBMAP). Linux only.
"""
import argparse
import fcntl
import hashlib
import os
import struct
import sys

PIECE = (4 << 30) - (4 << 20)  # below FAT's limit and a multiple of every cluster
FIBMAP, FIGETBSZ, BLKFLSBUF = 1, 2, 0x1261


def sizes(total, piece=PIECE):
    """Lengths of the files for an image of TOTAL bytes."""
    return [min(piece, total - at) for at in range(0, total, piece)]


def run(path):
    """(first byte on the volume, length) of a file, None when it has gaps."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        block = struct.unpack("i", fcntl.ioctl(f, FIGETBSZ, b"\0" * 4))[0]
        first = None
        for i in range((size + block - 1) // block):
            at = struct.unpack("i", fcntl.ioctl(f, FIBMAP, struct.pack("i", i)))[0]
            first = at if first is None else first
            if not at or at != first + i:
                return None
    return first * block, size


def joined(runs):
    """True when every run exists and starts where the one before it ends."""
    return all(runs) and all(a[0] + a[1] == b[0] for a, b in zip(runs, runs[1:]))


def allocate(names, lengths):
    """Make the files in one piece; what was tried in vain is removed at the end."""
    vain = []
    try:
        while True:
            for name, length in zip(names, lengths):
                with open(name, "xb") as f:
                    os.posix_fallocate(f.fileno(), 0, length)
            os.sync()
            runs = [run(n) for n in names]
            if joined(runs):
                return runs
            # Keep the place taken, so that the next try starts behind it.
            for name in names:
                vain.append(f"{name}.{len(vain)}.vain")
                os.rename(name, vain[-1])
    except OSError as error:
        for name in names:
            if os.path.exists(name):
                os.unlink(name)
        raise SystemExit(f"no free range of {sum(lengths)} bytes: {error}")
    finally:
        for name in vain:
            os.unlink(name)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("image", help="the root image")
    p.add_argument("target", help="first file on the card, for example disks/macos-desktop.img")
    p.add_argument("--replace", action="store_true", help="remove the files of an older root first")
    a = p.parse_args()
    total = os.path.getsize(a.image)
    if not total or total % 4096:
        sys.exit("the image is empty or not a multiple of 4096 bytes")
    lengths = sizes(total)
    names = [a.target] + [f"{a.target}.{i}" for i in range(2, len(lengths) + 1)]
    old = [a.target] + [f"{a.target}.{i}" for i in range(2, 10)]
    old = [n for n in old if os.path.exists(n)]
    if old and not a.replace:
        sys.exit("already there: " + " ".join(old))
    for n in old:
        os.unlink(n)
    os.sync()
    runs = allocate(names, lengths)
    digest = hashlib.sha256()
    with open(a.image, "rb") as source:
        for name, length in zip(names, lengths):
            with open(name, "r+b") as f:
                while length:
                    data = source.read(min(length, 4 << 20))
                    if not data:
                        sys.exit("the image became shorter")
                    f.write(data)
                    digest.update(data)
                    length -= len(data)
                f.flush()
                os.fsync(f.fileno())
    # What counts is the range on the device, as the kernel will read it.
    dev = os.stat(names[0]).st_dev
    base = f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}"
    start = int(open(base + "/start").read()) if os.path.exists(base + "/start") else 0
    check = hashlib.sha256()
    with open("/dev/block/%d:%d" % (os.major(dev), os.minor(dev))
              if os.path.exists("/dev/block") else
              "/dev/" + os.path.basename(os.path.realpath(base)), "rb") as disk:
        os.sync()
        fcntl.ioctl(disk, BLKFLSBUF)
        disk.seek(runs[0][0])
        left = total
        while left:
            data = disk.read(min(left, 4 << 20))
            if not data:
                break
            check.update(data)
            left -= len(data)
    if check.digest() != digest.digest():
        sys.exit("the sectors on the card do not hold the image")
    print(f"lba={start + runs[0][0] // 512} sectors={total // 512} files={len(names)} "
          f"sha256={digest.hexdigest()}")


if __name__ == "__main__":
    main()
