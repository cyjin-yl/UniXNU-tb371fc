#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Lists the resources of the frameworks that are in the cut dyld cache, for the root builder's --copy (one path a line).

A framework without its Resources has no bundle: its texts are nil and the program that inserts one into a menu aborts
(TextInputMenuAgent did). Programs are left out: the root builder takes them as jobs or with --program, and lowers them. Frameworks above --limit MiB are left out, unless --also names them; shader libraries always are,
l1.env takes those it needs. The paths are Apple's; the list itself stays out of the repository like everything taken from a volume."""
import argparse
import json
import os
import re
from pathlib import Path


def images(plan):
    return [i if isinstance(i, str) else i.get("name", i.get("path")) for i in json.loads(Path(plan).read_text())["images"]]


def is_program(path):
    """Mach-O, thin or universal. A Java class has the magic of a universal file, but there is none in these frameworks."""
    with open(path, "rb") as file:
        return file.read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def resources(overlay, names, limit, also=()):
    """Paths of the files and links under Resources, and (MiB, name) of the frameworks that are too large."""
    taken, large = [], []
    for name in names:
        match = re.fullmatch(r"(.*/([^/]+)\.framework/Versions/[^/]+)/\2", name)
        if not match:
            continue
        files = []
        size = 0
        for base, _, entries in os.walk(f"{overlay}{match[1]}/Resources"):
            for entry in entries:
                path = f"{base}/{entry}"
                if entry.endswith(".metallib") or os.path.islink(path) or is_program(path):
                    continue
                size += os.path.getsize(path)
                files.append(path[len(str(overlay)):])
        if size > limit << 20 and match[2] not in also:
            large.append((size >> 20, match[2]))
        else:
            taken += files
    return sorted(taken), sorted(large, reverse=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, help="plan.json of trim_dyld_cache.py cut")
    parser.add_argument("--overlay", required=True, help="the extracted Apple files")
    parser.add_argument("--limit", type=int, default=7, help="MiB of resources a framework may have")
    parser.add_argument("--also", action="append", default=[], help="a framework to take at any size")
    parser.add_argument("--with", dest="more", help="a list whose paths are kept")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    taken, large = resources(args.overlay.rstrip("/"), images(args.plan), args.limit, args.also)
    if args.more:
        taken = sorted({*taken, *Path(args.more).read_text().splitlines()} - {""})
    Path(args.output).write_text("".join(f"{path}\n" for path in taken))
    print(f"{len(taken)} files; left out: " + ", ".join(f"{name} {size}" for size, name in large))


if __name__ == "__main__":
    main()
