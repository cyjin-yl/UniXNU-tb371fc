#!/usr/bin/env python3
"""Build an empty synthetic CHRP v2 bank for the unmodified XNU parser.

The default 0x2000-byte bank follows the v2 layout documented by the actual
IONVRAM.cpp input: a 32-byte Apple header and a 16-byte common-region header.
It contains no variable records, nonce, key, policy, or hardware identity.
The three integer properties describe one synthetic bank, not physical Apple
firmware. The receiver must also have a real /options registry node.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path


DEFAULT_BANK_SIZE = 0x2000
MIN_BANK_SIZE = 0x40
MAX_BANK_SIZE = 0x100000
APPLE_HEADER_SIZE = 0x20
CHRP_HEADER_SIZE = 0x10
ADLER_START = 0x14


def _chrp_header(signature: int, size: int, name: bytes) -> bytes:
    if size < CHRP_HEADER_SIZE or size % CHRP_HEADER_SIZE:
        raise ValueError("CHRP partition length must be positive 16-byte blocks")
    if size // CHRP_HEADER_SIZE > 0xFFFF or len(name) >= 12:
        raise ValueError("CHRP header field out of range")
    header = bytearray(struct.pack("<BBH12s", signature, 0, size // 16, name))
    checksum = header[0] + sum(header[2:])
    while checksum > 0xFF:
        checksum = (checksum & 0xFF) + (checksum >> 8)
    header[1] = checksum
    return bytes(header)


def empty_nvram_bank(bank_size: int = DEFAULT_BANK_SIZE) -> bytes:
    """Return a checksummed, empty v2 bank with one public common partition.

    A minimum 64-byte bank is useful for parser boundary tests. The boot
    fixture uses the documented 8192-byte v2 layout, giving 8144 data bytes.
    No secure system partition or persistent controller is advertised.
    """
    if type(bank_size) is not int:
        raise TypeError("bank_size must be an integer")
    if bank_size < MIN_BANK_SIZE or bank_size > MAX_BANK_SIZE or bank_size % 16:
        raise ValueError("bank_size must be an aligned size in [0x40, 0x100000]")
    bank = bytearray(bank_size)
    bank[:CHRP_HEADER_SIZE] = _chrp_header(0x5A, APPLE_HEADER_SIZE, b"2nvram")
    bank[APPLE_HEADER_SIZE:APPLE_HEADER_SIZE + CHRP_HEADER_SIZE] = _chrp_header(
        0x70, bank_size - APPLE_HEADER_SIZE, b"2common"
    )
    # Generation and Apple padding remain zero. The stored checksum at 0x10
    # is outside its own range; it covers generation through the end of bank.
    struct.pack_into("<I", bank, 0x10, zlib.adler32(bank[ADLER_START:]) & 0xFFFFFFFF)
    return bytes(bank)


def chosen_properties(bank_size: int = DEFAULT_BANK_SIZE) -> dict[str, bytes]:
    """Return exact ADT property payloads to add to the existing /chosen node."""
    bank = empty_nvram_bank(bank_size)
    return {
        "nvram-bank-size": struct.pack("<I", len(bank)),
        "nvram-bank-count": struct.pack("<I", 1),
        "nvram-current-bank": struct.pack("<I", 0),
        "nvram-proxy-data": bank,
    }


def write_fixture(output: Path, bank_size: int = DEFAULT_BANK_SIZE) -> dict:
    """Write owned deterministic inputs and a manifest; no device is opened."""
    output.mkdir(parents=True, exist_ok=True)
    properties = chosen_properties(bank_size)
    records = {}
    for name, data in properties.items():
        filename = name + ".bin"
        (output / filename).write_bytes(data)
        records[name] = {
            "file": filename,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if name != "nvram-proxy-data":
            records[name]["value_u32le"] = struct.unpack("<I", data)[0]
    manifest = {
        "schema": "empty-synthetic-chrp-v2-v1",
        "node": "/chosen",
        "properties": records,
        "format": 2,
        "generation": 0,
        "partitions": [
            {"name": "2nvram", "offset": 0, "bytes": APPLE_HEADER_SIZE},
            {"name": "2common", "offset": APPLE_HEADER_SIZE,
             "bytes": bank_size - APPLE_HEADER_SIZE, "variable_count": 0},
        ],
        "system_partition": False,
        "persistent_controller": False,
        "synthetic_single_bank": True,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--bank-size", type=lambda value: int(value, 0),
                        default=DEFAULT_BANK_SIZE)
    args = parser.parse_args()
    print(json.dumps(write_fixture(args.out, args.bank_size), indent=2))


if __name__ == "__main__":
    main()
