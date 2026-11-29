# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026, UniXNU contributors. All rights reserved.
"""Empty volatile CHRP v1 firmware input for the real IODTNVRAM reader.

The layout follows ``empty_nvram_proxy`` in UniXNU/UniXNU's
scripts/unixnu/devicetree.py at 8542980d02b4d2cc5c32ee3542de1760b2562aac.
XNU ac9718fb1af618d5ce8678d0dc6e8a58f252216f consumes it through
iokit/Kernel/IONVRAM.cpp and IONVRAMCHRPHandler.cpp.

This describes an initially empty, memory-backed firmware bank. It supplies
no security variables and makes no promise of persistence across QEMU runs.
The platform ADT must also include /options for ArmDTPlatform::configure().
"""
import struct
import zlib


BANK_SIZE = 0x2000
COMMON_SIZE = 0x800


def _partition_header(name, length):
    """CHRP length includes its header and is counted in 16-byte blocks."""
    header = bytearray(struct.pack("<BBH12s", 0x70, 0, length // 16, name))
    checksum = sum(header)
    while checksum > 0xff:
        checksum = (checksum & 0xff) + (checksum >> 8)
    header[1] = checksum
    return header


def empty_nvram_proxy():
    """Return the four /chosen properties required by IODTNVRAM's handler."""
    bank = bytearray(BANK_SIZE)
    bank[:16] = _partition_header(b"nvram", 32)
    bank[32:48] = _partition_header(b"common", 16 + COMMON_SIZE)
    free_offset = 48 + COMMON_SIZE
    bank[free_offset:free_offset + 16] = _partition_header(b"free", BANK_SIZE - free_offset)
    # The generation starts at byte 20. Generation/padding and variable data
    # remain zero; the Adler field at byte 16 is outside its own checksum.
    struct.pack_into("<I", bank, 16, zlib.adler32(bank[20:]))
    return [
        ("nvram-bank-size", struct.pack("<I", BANK_SIZE)),
        ("nvram-bank-count", struct.pack("<I", 1)),
        ("nvram-current-bank", struct.pack("<I", 0)),
        ("nvram-proxy-data", bytes(bank)),
    ]
