#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The plan for Sosetta's `cache-seal` when the whole shared cache is converted, and the image list for `cache-translate`.

usage: cache_plan.py dyld_shared_cache_arm64e PLAN.json IMAGES.txt
"""
import json
from pathlib import Path
import struct
import sys

# Sosetta refuses their seal; dyld loads them only for a DYLD_IMAGE_SUFFIX
REFUSED = ("/usr/lib/system/libcorecrypto_noasm.dylib", "/usr/lib/system/libcorecrypto_trace.dylib")


def images(cache):
    """Install names from the image table (dyld_cache_header.imagesOffset, 0x1c0)."""
    first, count = struct.unpack_from("<II", cache, 0x1C0)
    names = []
    for index in range(count):
        at = struct.unpack_from("<QQQII", cache, first + 32 * index)[3]
        names.append(cache[at:cache.index(b"\0", at)].decode())
    return names


def main():
    source, plan, listing = map(Path, sys.argv[1:4])
    every = images(source.read_bytes())
    chosen = sorted(set(every) - set(REFUSED))
    plan.write_text(json.dumps({"schema": "route-a-trimmed-dyld-cache-plan-v1", "programs": [], "images": chosen, "delayed_images": [],
                                "not_in_cache": list(REFUSED), "cache_images": len(every), "stored_bytes": 0}, indent=1) + "\n")
    listing.write_text("".join(f"--image\n{name}\n" for name in chosen))
    print(len(every), "images in the cache,", len(chosen), "in the plan")


if __name__ == "__main__":
    main()
