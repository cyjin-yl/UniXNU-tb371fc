#!/usr/bin/env python3
"""Exercise the fixed XnuPrelink relocation implementation on native link output.

No provider, loader or guest is run. The two memory images are discarded after
the ordinary pointer maps and linker-authored instruction references agree.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from route_a_fileset_native import metadata, offset_fixups, require

PINS = {
    "kc_image": "0827ad4e5eabcfeca74aa8606cbc1e0cd56dfba577be0334b662c930b11355c5",
    "fileset_layout": "85e23971aab0342896ead15069ae309272f5a08bcfa21a68e599ff3b5e672151",
}


def run(kernel, upstream):
    modules = {}
    for name, digest in PINS.items():
        path = upstream / (name + ".py")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                "XnuPrelink source differs: " + str(path))
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        modules[name] = module
    raw = kernel.read_bytes()
    native = modules["kc_image"].Image(raw)
    layout_module = modules["fileset_layout"]
    pointers = offset_fixups(raw)
    require(native.fixups() == pointers, "native format-6 readers disagree")
    records = list(layout_module.split_references(native))
    result = {"schema": "route-a-fileset-native-interop-v1", "kernel_bytes": len(raw),
              "kernel_sha256": hashlib.sha256(raw).hexdigest(), "upstream_sources": PINS,
              "metadata": metadata(raw), "split_reference_count": len(records),
              "split_kinds": dict(Counter(record[0] for record in records)),
              "straddling_4k_sites": sum((site - native.base) % 4096 == 4092 for site in pointers),
              "relocations": [], "boot_verified": False, "provider_conversion_complete": False}
    for moved in (False, True):
        layout = layout_module.Layout.__new__(layout_module.Layout)
        layout.native, layout.cache = native, SimpleNamespace(base=native.base)
        layout.placements = {segment["name"]: segment["va"] + (index + 1) * 0x4000 * moved
                             for index, segment in enumerate(native.segments)}
        size = max(layout.placements[s["name"]] - native.base + s["filesize"] for s in native.segments)
        require(0 < size <= 256 * 1024 * 1024, "native probe memory image exceeds 256 MiB")
        data = bytearray(size)
        for segment in native.segments:
            at = layout.placements[segment["name"]] - native.base
            data[at:at + segment["filesize"]] = raw[segment["fileoff"]:segment["fileoff"] + segment["filesize"]]
        before = bytes(data)
        actual, counts = layout_module.relocate_native(data, layout)
        expected = {layout.translate(site): (layout.translate(value[0]),) + value[1:]
                    for site, value in pointers.items()}
        require(actual == expected, "relocated pointer targets disagree")
        require(moved or data == before, "identity relocation changed image bytes")
        result["relocations"].append({"case": "separate_segment_moves" if moved else "identity",
                                      "counts": dict(counts), "pointers": len(actual),
                                      "changed_bytes": sum(a != b for a, b in zip(data, before))})
    return dict(result, status="passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--xnuprelink", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.kernel, args.xnuprelink), indent=2))


if __name__ == "__main__":
    main()
