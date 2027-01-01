#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Sign a large block root whose hashes stay on the card (scripts/route_a_owner_ufs_root/hash_table.h).

    hash_table.py --private owner.pem --image root.raw --volume-uuid UUID --output root.vroot

Appends the table to the image: after that the file is what goes on the card, in full 4 MiB. The manifest signs the blocks of the
table and has 1/128 of the size. sign_root.py is for roots whose hashes the kernel keeps in memory.
"""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sign_root import BLOCK, sign_file  # noqa: E402

MAGIC, ROUND = b"TBHASH01", 4 << 20


def table(image, volume):
    """The blocks of the table: one that names the root, then the hashes."""
    size = image.stat().st_size
    if not size or size % BLOCK:
        raise SystemExit("the image must be whole 4 KiB blocks")
    with image.open("rb") as file:      # one thread hashes about 1 GiB/s, more than the disks give
        hashes = b"".join(hashlib.sha256(file.read(BLOCK)).digest() for _ in range(size // BLOCK))
    return (struct.pack("<8sQ16s", MAGIC, size, volume.bytes).ljust(BLOCK, b"\0")
            + hashes + bytes(-len(hashes) % BLOCK))


def append(image, blocks):
    """The table ends where the file ends, at a multiple of 4 MiB. Returns the size of the file."""
    size = image.stat().st_size
    end = -(-(size + len(blocks)) // ROUND) * ROUND
    with image.open("r+b") as file:
        file.truncate(end)
        file.seek(end - len(blocks))
        file.write(blocks)
        file.flush()
        os.fsync(file.fileno())
    return end


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--private", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--volume-uuid", type=uuid.UUID, required=True)
    parser.add_argument("--generation", type=int, default=1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    blocks = table(args.image, args.volume_uuid)
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as file:
        file.write(blocks)
        file.flush()
        args.output.write_bytes(sign_file(file.name, args.volume_uuid, args.generation, args.private))
    print(f"U={str(args.volume_uuid).upper()} N={append(args.image, blocks) // 512}")


if __name__ == "__main__":
    main()
