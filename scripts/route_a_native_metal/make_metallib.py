#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Put AIR bitcode into a Metal library file without Apple's tools.

  make_metallib.py OUT IN.bc NAME:TYPE [NAME:TYPE ...]     TYPE: vertex, fragment or kernel

Every function entry names the whole module; the loader takes the function by its name.
"""
import hashlib
import struct
import sys

TYPES = {"vertex": 0, "fragment": 1, "kernel": 2}


def tag(name, data):
    return name + struct.pack("<H", len(data)) + data


def main():
    out, source, *functions = sys.argv[1:]
    code = open(source, "rb").read()
    if code[:4] == b"BC\xc0\xde":  # bitcode wrapper; the CPU type is "any"
        code += bytes(-len(code) % 4)
        code = struct.pack("<5I", 0x0B17C0DE, 0, 20, len(code), 0xFFFFFFFF) + code
    code += bytes(-len(code) % 16)
    entries = b""
    for index, item in enumerate(functions):
        name, kind = item.split(":")
        body = (tag(b"NAME", name.encode() + b"\0") + tag(b"TYPE", bytes([TYPES[kind]]))
                + tag(b"HASH", hashlib.sha256(code).digest()) + tag(b"OFFT", struct.pack("<3Q", 0, 0, index * len(code)))
                + tag(b"MDSZ", struct.pack("<Q", len(code))) + b"ENDT")
        entries += struct.pack("<I", len(body) + 4) + body
    listing = struct.pack("<I", len(functions)) + entries
    metadata = 88 + len(listing)
    body = listing + code * len(functions)
    header = b"MTLB" + bytes.fromhex("01000200080000010f000000")
    header += struct.pack("<9Q", 88 + len(body), 88, len(listing) - 4, metadata, 0, metadata, 0, metadata, len(code) * len(functions))
    open(out, "wb").write(header + body)


main()
