#!/usr/bin/env python3
"""Read a bounded original cache function and diagnose literal-address lifetime.

Exit 1 means the diagnostic completed with unproven PAuth candidates. This
read-only command never authorizes a rewrite, even when a local lifetime closes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import sys
import time

import capstone
import numpy as np

from route_a_zeta import zeta_dyld_cache as dc, zeta_userland_code as code
from route_a_zeta import zeta_userland_pauth as pauth
from route_a_zeta.zeta_literal_pool import literal_use_observations
from route_a_zeta.zeta_macho_entries import cache_declared_entries


ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("scripts/probe_route_a_literal_pool.py",
           "scripts/route_a_zeta/zeta_literal_pool.py",
           "scripts/route_a_zeta/zeta_userland_code.py",
           "scripts/route_a_zeta/zeta_dyld_cache.py",
           "scripts/route_a_zeta/zeta_userland_pauth.py",
           "scripts/route_a_zeta/zeta_macho_entries.py",
           "scripts/arm64_lowering/instructions.py")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_pins():
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def inspect(args):
    started = time.monotonic()
    report = dict(schema="route-a-literal-lifetime-diagnostic-v1",
                  scope="one-original-bounded-function",
                  complete=False, data_exclusion_admitted=False, applied_edit_count=0,
                  whole_owner_verified=False, whole_cache_verified=False,
                  whole_cache_entry_guards_verified=False, conversion_domain_admitted=False,
                  cache_rewrite_verified=False, guest_execution_verified=False,
                  target_execution_verified=False, os_boot_verified=False,
                  cleanup_completed=False, source_sha256=source_pins(),
                  environment=dict(python=platform.python_version(),
                                   capstone=capstone.__version__, numpy=np.__version__))
    cache = None
    try:
        cache = dc.Cache(args.cache)
        cache.check_opened_generations()
        owners = [(address, path) for address, path in cache.images if path == args.owner]
        require(len(owners) == 1, "expected exactly one original owner")
        image = dc.Image(cache, *owners[0])
        strong, weak, starts = image.roots()
        require(args.start in starts and args.start in strong | weak,
                "requested address is not an actual metadata function start")
        following = sorted(address for address in starts if address > args.start)
        require(following and following[0] == args.end,
                "requested end is not the next original function start")
        require(0 < args.end - args.start <= 65536 and args.start % 4 == args.end % 4 == 0,
                "invalid bounded function extent")
        containing = [section for section in image.instruction_sections()
                      if section["addr"] <= args.start < args.end <= section["addr"] + section["size"]]
        require(len(containing) == 1, "atom must lie in one original instruction section")
        raw = cache.read(args.start, args.end - args.start)
        digest = hashlib.sha256(raw).hexdigest()
        require(digest == args.atom_sha256, "original atom digest differs")

        def translate(address, size):
            offset = address - args.start
            require(0 <= offset and 0 <= size and offset + size <= len(raw),
                    "diagnostic read leaves the original atom")
            return offset

        insns = code.decode(raw, [dict(addr=args.start, offset=0, size=len(raw))])
        declared = cache_declared_entries(cache, image.address)
        result = code.prove_roots(insns, raw, translate, strong, weak, starts, set(),
                                  guard_entries=declared, section_ends={args.end})
        _, proven, data_words, tables, anomalies, roots = result
        observations = literal_use_observations(
            insns, raw, translate, strong, starts, proven,
            set(strong) | set(weak) | set(starts) | set(declared))
        candidates = []
        for index in pauth.candidate_indices(np.frombuffer(raw, dtype="<u4")):
            address = args.start + 4 * int(index)
            candidates.append(dict(address=hex(address),
                word=hex(int.from_bytes(raw[4 * int(index):4 * int(index) + 4], "little")),
                proven_code=address in proven, kept_data=address in data_words))
        unproven = [row for row in candidates if not row["proven_code"] and not row["kept_data"]]
        require(not any(row["data_exclusion_admitted"] for row in observations),
                "diagnostic unexpectedly granted data admission")
        cache.check_opened_generations()
        require(cache.read(args.start, len(raw)) == raw, "original atom changed during observation")
        require(source_pins() == report["source_sha256"], "diagnostic sources changed")
        report.update(complete=True,
            status="blocked-unproven-candidates" if unproven else "diagnostic-completed",
            owner=args.owner, image_address=hex(image.address),
            atom=dict(start=hex(args.start), end=hex(args.end), bytes=len(raw), sha256=digest,
                      root_kind="unwind" if args.start in strong else "function-start"),
            cache=dict(main_name=cache.files[0].path.name, members=len(cache.files),
                       images=len(cache.images),
                       opened_generations=[dict(name=member.path.name, **member.opened_generation)
                                           for member in cache.files]),
            proven_instructions=len(proven), table_count=len(tables),
            anomalies=anomalies, observations=observations,
            candidates=candidates, unproven_candidates=unproven,
            inputs_unchanged=True, sources_unchanged=True,
            cache_wide_slide_targets_scanned=False,
            complete_owner_entries_scanned=False,
            own_declared_entries_scanned=True)
    except Exception as error:
        report.update(status="diagnostic-error",
                      error=dict(type=type(error).__name__, message=str(error)))
    finally:
        if cache is not None:
            for member in cache.files:
                member.close()
        report["cleanup_completed"] = True
        report["seconds"] = round(time.monotonic() - started, 6)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--start", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--end", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--atom-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{64}", args.atom_sha256):
        parser.error("--atom-sha256 must be a lowercase SHA-256 digest")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Reserve a new report before reading inputs; never overwrite an existing file.
    with args.output.open("x") as stream:
        report = inspect(args)
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps({key: report.get(key) for key in
                      ("complete", "status", "data_exclusion_admitted",
                       "proven_instructions", "unproven_candidates", "error")}, sort_keys=True))
    if not report["complete"]:
        return 2
    return 1 if report["unproven_candidates"] else 0


if __name__ == "__main__":
    sys.exit(main())
