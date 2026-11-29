#!/usr/bin/env python3
"""Materialize a kernel collection through the pinned DarwinBoot C copy loop.

The collection's own chains remain encoded: XNU fixes them after entry. This
command never executes an original arm64e image or treats host loading as proof
of a converted provider's ABI. Its output is the actual RAM image for a later
execution consumer, with collection and embedded-kernel geometry kept separate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import time

import probe_route_a_loader as loader
from route_a_fileset_image import header, member, kernel_fixups, LC_CHAINED
from route_a_fileset_native import require


def collection(data):
    root = header(data)
    require(root.kind == 12 and root.at == 0, "expected a root MH_FILESET")
    require("com.apple.kernel" in root.entries, "collection lacks the native kernel")
    loaded = [item for item in root.segments if item["size"]]
    require(0 < len(loaded) <= 64, "collection exceeds DarwinBoot's segment capacity")
    base = min(item["va"] for item in loaded)
    end = max(item["va"] + item["size"] for item in loaded)
    require(base == root.base and base % 4096 == 0 and
            end - base <= loader.WINDOW_SIZE - loader.BLOCK_SIZE,
            "collection does not fit the DarwinBoot initial window")
    require(5 in root.commands, "collection lacks LC_UNIXTHREAD")
    entry = struct.unpack_from("<Q", data, root.commands[5][0][0] + 272)[0]
    require(entry % 4 == 0 and any(item["initprot"] & 4 and
            item["va"] <= entry < item["va"] + item["filesize"] for item in loaded),
            "collection entry is outside backed executable memory")
    require(LC_CHAINED in root.commands, "collection lacks its XNU fixup metadata")
    ordinary = root.subtype == 0
    fixups = kernel_fixups(data, root, ordinary=ordinary)
    members, zero = {}, []
    for identifier in root.entries:
        item = member(data, root, identifier)
        require(item.subtype == root.subtype, "collection and member CPU subtype differ")
        require(item.flags & 0x80000000, "indexed image lacks MH_IN_FILESET")
        require(item.size <= len(data) - item.at, "member commands are truncated")
        require(root.offset(item.base, item.size) == item.at,
                "complete member header is not in its advertised root mapping")
        for seg in item.segments:
            if not seg["size"]:
                continue
            parent = next(s for s in loaded if s["va"] <= seg["va"] and
                          seg["va"] + seg["size"] <= s["va"] + s["size"])
            extra = seg["initprot"] & ~parent["initprot"]
            # XNU initially maps collection/kext DATA_CONST RWNX and later
            # protects it RNX (arm_vm_init.c / vm_prot_finalize). Original
            # filesets retain RW member metadata inside an R-only aggregate.
            # This one format contract does not grant executable permissions
            # or permit any other member/root protection disagreement.
            deferred_const = (seg["name"] == parent["name"] == "__DATA_CONST"
                              and seg["initprot"] == seg["maxprot"] == 3
                              and parent["initprot"] == parent["maxprot"] == 1)
            require(extra == 0 or deferred_const,
                    "member requests permissions absent from its root mapping")
        if identifier == "com.apple.kernel":
            require(item.kind == 2 and 5 in item.commands,
                    "native member is not an executable kernel")
            own_entry = struct.unpack_from("<Q", data, item.commands[5][0][0] + 272)[0]
            require(own_entry == entry, "root and native kernel entries differ")
        members[identifier] = dict(header_fileoff=item.at, header_va=item.base,
                                  header_bytes=item.size, cpu_subtype=item.subtype,
                                  filetype=item.kind, segment_count=len(item.segments))
        for sec in item.sections:
            if sec["flags"] & 0xff in {1, 0xc, 0x12} and sec["size"]:
                zero.append(dict(segment=identifier + ":" + sec["segment"],
                                 section=sec["name"], vmaddr=sec["addr"], size=sec["size"]))
    segments = [dict(name=s["name"], vmaddr=s["va"], vmsize=s["size"],
                     fileoff=s["fileoff"], filesize=s["filesize"],
                     initprot=s["initprot"], maxprot=s["maxprot"], flags=s["flags"])
                for s in loaded]
    for seg in segments:
        require(seg["vmaddr"] % 4096 == 0 and seg["vmsize"] % 4096 == 0,
                "collection mapping is not page aligned")
        require(seg["flags"] in (0, 4), "unsupported collection segment flags")
    contract = dict(virtual_base=base, memory_span=end - base,
                    entry_offset=entry - base)
    strict = dict(metadata=dict(entry=entry, load_contract=contract),
                  segments=segments, zero_sections=zero)
    facts = dict(members=members, ordinary_arm64=ordinary,
                 chained_pointer_count=len(fixups),
                 authenticated_pointer_count=sum(bool(v[1]) for v in fixups.values()),
                 virtual_slide=0, fixups_applied_by_loader=False,
                 fixups_owned_by="XNU arm_init",
                 kernel_entry_va=entry, collection_base_va=base,
                 embedded_kernel_header_va=members["com.apple.kernel"]["header_va"])
    return strict, facts


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="route-a-fileset-load-v1", status="failed",
                  started=time.time(), kernel_executed=False,
                  provider_runtime_verified=False, os_boot_verified=False)
    try:
        path = args.kernelcache.resolve(strict=True)
        require(output not in path.parents, "output contains its input kernel")
        data = path.read_bytes()
        report["input"] = dict(path=str(path), size=len(data),
                               sha256=hashlib.sha256(data).hexdigest())
        config = json.loads(loader.CONFIG.read_text())
        sources = loader.public_sources(config, args.sources.resolve())
        strict, facts = collection(data)
        report["collection"] = facts
        report["load_contract"] = strict["metadata"]["load_contract"]
        compiler = Path(loader.shutil.which(args.cc) or args.cc).resolve(strict=True)
        lib = loader.build_harness(sources, output, compiler, report)
        report["byte_load"] = loader.verify_load(lib, data, strict, output / "kernel.load.bin")
        report["boot_args_abi"] = loader.check_abi(lib)
        report["source_files"] = {name: {key: value for key, value in record.items() if key != "bytes"}
                                  for name, record in sources.items()}
        report["input_unchanged"] = hashlib.sha256(path.read_bytes()).hexdigest() == report["input"]["sha256"]
        require(report["input_unchanged"], "input changed while its image was copied")
        report["status"] = "fileset_loaded"
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    report["finished"] = time.time()
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", type=Path, required=True)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    report = run(args)
    print(json.dumps({key: report.get(key) for key in
                     ("status", "error", "load_contract", "kernel_executed")}, indent=2))
    return report["status"] != "fileset_loaded"


if __name__ == "__main__":
    raise SystemExit(main())
