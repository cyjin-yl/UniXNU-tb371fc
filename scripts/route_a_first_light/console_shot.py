#!/usr/bin/env python3
"""Take the screenshots out of a recorded USB console log and write them as PNG files.

The kernel sends one every tb371fc-display-shot=SECONDS: a line "@@SHOT bytes", then a binary PPM."""
import argparse
import re
import struct
import zlib
from pathlib import Path


def shots(log):
    for match in re.finditer(rb"@@SHOT (\d+)\r?\n", log):
        data = log[match.end():match.end() + int(match[1])]
        header = re.match(rb"P6 (\d+) (\d+) 255\n", data)
        if header and len(data) == int(match[1]):
            width, height = int(header[1]), int(header[2])
            if len(data) - header.end() == 3 * width * height:
                yield width, height, data[header.end():]


def png(width, height, rgb):
    chunk = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + rgb[at:at + 3 * width] for at in range(0, len(rgb), 3 * width))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", type=Path)
    parser.add_argument("prefix", help="writes PREFIX-0.png, PREFIX-1.png, ...")
    args = parser.parse_args()
    for number, (width, height, rgb) in enumerate(shots(args.log.read_bytes())):
        Path(f"{args.prefix}-{number}.png").write_bytes(png(width, height, rgb))
        print(f"{args.prefix}-{number}.png {width}x{height}")
