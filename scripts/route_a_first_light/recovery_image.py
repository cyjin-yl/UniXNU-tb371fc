#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Wrap a packed first-light file as the boot image TB371FC's recovery_a takes.

The bootloader reads an Android boot image, header version 2: one gzip kernel,
a ramdisk and one device tree. XNU uses neither the ramdisk nor that tree; the
bootloader needs both (it matches qcom,msm-id and edits the tree). This script
writes a file, checks it, and never opens a device.

The last 8 KiB of recovery_a hold the boot menu's settings and the AVB footer.
The image must therefore end below 99 MiB, and whoever writes it must write
only the image's own bytes.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct

PAGE, HEADER_BYTES = 4096, 1660
PARTITION, LIMIT = 100 << 20, 99 << 20
KERNEL, RAMDISK, TAGS, DTB = 0x8000, 0x1000000, 0x100, 0x1f00000
# An empty "newc" archive: the trailer only.
EMPTY_CPIO = (b"070701" + b"0" * 8 * 11 + b"0000000B" + b"0" * 8 + b"TRAILER!!!\0").ljust(512, b"\0")


def compress(data):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", compresslevel=9, mtime=0, filename="") as stream:
        stream.write(data)
    return out.getvalue()


def pages(data):
    return data + bytes(-len(data) % PAGE)


def wrap(image, dtb, command_line=b""):
    """Return the boot image for an arm64 Image and a flattened device tree."""
    if image[56:60] != b"ARM\x64" or struct.unpack_from("<Q", image, 16)[0] != len(image):
        raise ValueError("the kernel is not a packed arm64 Image with its own size in the header")
    if struct.unpack_from(">2I", dtb) != (0xd00dfeed, len(dtb)):
        raise ValueError("not one complete device tree")
    if len(command_line) >= 512:
        raise ValueError("command line too long")
    kernel, ramdisk = compress(image), compress(EMPTY_CPIO)
    digest = hashlib.sha1()
    for part in (kernel, ramdisk, b"", b"", dtb):  # second and recovery_dtbo are empty
        digest.update(part + struct.pack("<I", len(part)))
    header = struct.pack("<8s10I16s512s32s1024sIQIIQ", b"ANDROID!", len(kernel), KERNEL, len(ramdisk), RAMDISK,
                         0, 0, TAGS, PAGE, 2, 0, b"", command_line, digest.digest(), b"", 0, 0,
                         HEADER_BYTES, len(dtb), DTB)
    assert len(header) == HEADER_BYTES
    return pages(header) + pages(kernel) + pages(ramdisk) + pages(dtb)


def check(data):
    """Read a boot image back the way the bootloader does; return its parts' facts."""
    magic, kernel_size, _, ramdisk_size, _, second, _, _, page, version = struct.unpack_from("<8s9I", data)
    header_size, dtb_size = struct.unpack_from("<II", data, 1644)[0], struct.unpack_from("<I", data, 1648)[0]
    if (magic, page, version, second, header_size) != (b"ANDROID!", PAGE, 2, 0, HEADER_BYTES):
        raise ValueError("not a version 2 boot image with 4 KiB pages")
    if len(data) > LIMIT:
        raise ValueError("the image reaches the settings block or the AVB footer of recovery_a")
    at, parts = PAGE, []
    for size in (kernel_size, ramdisk_size, dtb_size):
        parts.append(data[at:at + size])
        at += size + -size % PAGE
    if at != len(data):
        raise ValueError("the parts do not fill the file")
    image = gzip.decompress(parts[0])
    if struct.unpack_from("<Q", image, 16)[0] != len(image) or image[56:60] != b"ARM\x64":
        raise ValueError("the kernel does not decompress to a complete arm64 Image")
    if struct.unpack_from(">2I", parts[2]) != (0xd00dfeed, dtb_size):
        raise ValueError("damaged device tree")
    return {"bytes": len(data), "limit": LIMIT, "partition": PARTITION, "sha256": hashlib.sha256(data).hexdigest(),
            "kernel_gzip_bytes": kernel_size, "kernel_bytes": len(image),
            "kernel_sha256": hashlib.sha256(image).hexdigest(), "text_offset": struct.unpack_from("<Q", image, 8)[0],
            "dtb_sha256": hashlib.sha256(parts[2]).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", type=Path, required=True, help="output of pack.py --first-light")
    parser.add_argument("--dtb", type=Path, required=True, help="the board device tree the bootloader accepts")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().parts[1:2] == ("dev",) or args.output.exists():
        raise SystemExit("the output must be a new ordinary file")
    data = wrap(args.image.read_bytes(), args.dtb.read_bytes())
    facts = check(data)
    args.output.write_bytes(data)
    print(json.dumps(facts, indent=2))


if __name__ == "__main__":
    main()
