#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""What to write into an image that is on the card already, so that it becomes a newer one of the same size.

usage: card_delta.py OLD NEW OUT

OUT.bin.N holds the changed blocks of 64 KiB, at most 1 GiB a part. OUT.sh.N puts them in place: `sh OUT.sh.N OUT.bin.N IMAGE`. It uses dd
alone, so the shell of the boot menu is enough, and the file keeps its place on the card, which the kernel's boot arguments name.
OUT.back.N reads the same blocks: `sh OUT.back.N IMAGE | sha256sum` must equal the SHA-256 of OUT.bin.N. Drop the page cache before it.
"""
import os
import sys

GRAIN, STEP, GAP, PART = 65536, 256, 4, 16384


def ranges(old, new):
    """[first, after the last] of the changed blocks; small gaps are written too."""
    found, at = [], 0
    while True:
        a, b = old.read(GRAIN * STEP), new.read(GRAIN * STEP)
        if not b:
            return found
        if a != b:
            for offset in range(0, len(b), GRAIN):
                if a[offset:offset + GRAIN] != b[offset:offset + GRAIN]:
                    block = at + offset // GRAIN
                    if found and block - found[-1][1] <= GAP:
                        found[-1][1] = block + 1
                    else:
                        found.append([block, block + 1])
        at += STEP


def main():
    with open(sys.argv[1], "rb") as old, open(sys.argv[2], "rb") as new:
        size = os.fstat(new.fileno()).st_size
        if size != os.fstat(old.fileno()).st_size:
            raise SystemExit("the two images differ in size")
        changed = ranges(old, new)
        print(len(changed), "ranges,", sum(last - first for first, last in changed) * GRAIN >> 20, "MiB")
        pieces, part, used = [[]], 0, 0
        for first, last in changed:
            while first < last:
                if used == PART:
                    pieces.append([])
                    used = 0
                count = min(last - first, PART - used)
                pieces[-1].append((used, first, count))
                used, first = used + count, first + count
        for part, lines in enumerate(pieces):
            with open(f"{sys.argv[3]}.bin.{part}", "wb") as out:
                for _, first, count in lines:
                    out.write(os.pread(new.fileno(), count * GRAIN, first * GRAIN))
            with open(f"{sys.argv[3]}.sh.{part}", "w") as out:
                out.writelines(f"dd if=$1 of=$2 bs={GRAIN} skip={skip} seek={first} count={count} conv=notrunc 2>/dev/null || exit 1\n" for skip, first, count in lines)
            with open(f"{sys.argv[3]}.back.{part}", "w") as out:
                out.writelines(f"dd if=$1 bs={GRAIN} skip={first} count={count} 2>/dev/null || exit 1\n" for _, first, count in lines)


if __name__ == "__main__":
    main()
