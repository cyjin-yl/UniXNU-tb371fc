#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Tell Open Directory that no account can have a credential in the Secure Enclave, because this board has none.

macOS for arm64 takes the Secure Enclave for granted. When a password is set, the local node's module first makes a credential there. Here that
fails, and the module then drops the whole change: the account exists and has no password at all. The module has a branch for an account that is
"not eligible" for such a credential. It keeps the password as a salted hash, as on a Mac without the chip. This makes every account take it.

  no_sep_credential.py PLISTFILE OUTPUT     PLISTFILE: /System/Library/OpenDirectory/Modules/PlistFile.bundle/Contents/MacOS/PlistFile

The output is the arm64e part alone. Its page hashes are renewed, for the translator's check; Apple's signature over them is no longer valid.
Convert it as any other program of the root.
"""
import hashlib
import struct
import sys
from pathlib import Path

FUNCTION = b"__plistfile_attrs_is_eligible_for_sepCredential"
PACIBSP, NO, RETURN = 0xD503237F, 0x52800000, 0xD65F03C0    # the function's first instruction; mov w0, #0; ret


def arm64e(data):
    if data[:4] != b"\xca\xfe\xba\xbe":
        return data
    for i in range(struct.unpack_from(">I", data, 4)[0]):
        cpu, subtype, offset, size, _ = struct.unpack_from(">5I", data, 8 + 20 * i)
        if (cpu, subtype & 0xFFFFFF) == (0x0100000C, 2):
            return data[offset:offset + size]
    raise ValueError("no arm64e part")


def renew(data, signature, place):
    """The hash of the page with PLACE, in every code directory of the signature."""
    blobs = struct.unpack_from(">I", data, signature + 8)[0]
    done = 0
    for i in range(blobs):
        start = signature + struct.unpack_from(">I", data, signature + 16 + 8 * i)[0]
        if struct.unpack_from(">I", data, start)[0] != 0xFADE0C02:
            continue
        hashes, = struct.unpack_from(">I", data, start + 16)
        limit, length, kind, _, shift = struct.unpack_from(">I4B", data, start + 32)
        page = place >> shift
        digest = hashlib.new({1: "sha1", 2: "sha256", 3: "sha256", 4: "sha384"}[kind], data[page << shift:min((page + 1) << shift, limit)]).digest()
        at = start + hashes + page * length
        data[at:at + length] = digest[:length]
        done += 1
    if not done:
        raise ValueError("no code directory")


def change(data):
    data = bytearray(arm64e(data))
    magic, count = struct.unpack_from("<I12xI", data, 0)
    if magic != 0xFEEDFACF:
        raise ValueError("not a 64-bit Mach-O")
    at, text, table, signature = 32, None, None, None
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, at)
        if command == 0x19 and data[at + 8:at + 24].rstrip(b"\0") == b"__TEXT":
            text = struct.unpack_from("<QQQQ", data, at + 24)
        elif command == 2:
            table = struct.unpack_from("<4I", data, at + 8)
        elif command == 0x1D:
            signature = struct.unpack_from("<I", data, at + 8)[0]
        at += size
    if not text or not table or not signature:
        raise ValueError("no __TEXT, symbols or signature")
    symbols, number, strings, _ = table
    found = set()
    for i in range(number):
        name, value = struct.unpack_from("<I4xQ", data, symbols + 16 * i)
        start = strings + name
        if data[start:start + len(FUNCTION) + 1] == FUNCTION + b"\0":
            found.add(value)
    if len(found) != 1:
        raise ValueError("%d functions of that name, not one" % len(found))
    place = found.pop() - text[0] + text[2]
    if struct.unpack_from("<I", data, place)[0] != PACIBSP:
        raise ValueError("the function does not begin as expected")
    struct.pack_into("<II", data, place, NO, RETURN)
    renew(data, signature, place)
    return bytes(data)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    Path(sys.argv[2]).write_bytes(change(Path(sys.argv[1]).read_bytes()))
