#!/usr/bin/env python3
"""Prepare the exact public bootstrap source for retained-provider owner tests.

The pager preparation tree has four files and does not contain this bootstrap.
Fetch its separately pinned original, append patch, and upstream patch license;
keep all source material outside the repository and verify the reconstruction.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import urllib.request

import build_route_a_corecrypto as build
import prepare_route_a_xnu as pager


def prepare(output: Path) -> dict:
    raw = (build.GLUE / "sources.json").read_bytes()
    record = json.loads(raw)
    build.require(record["schema"] == "route-a-corecrypto-source-contract-v1", "wrong source contract")
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "route-a-retained-startup-test-source-v1", "status": "incomplete",
              "source_record_sha256": build.sha(raw), "downloads": [],
              "kernel_compiled": False, "kernel_executed": False}

    def fetch(entry: dict, destination: str) -> bytes:
        url = pager.raw_url(entry["repository"], entry["commit"], entry["path"])
        build.require(entry.get("url", url) == url, "source URL differs from its pinned revision")
        size = entry.get("size")
        build.require(size is None or type(size) is int and 0 < size <= 2 * 1024 * 1024,
                      "source size is invalid")
        limit = size if size is not None else 2 * 1024 * 1024
        with urllib.request.urlopen(url, timeout=45) as response:
            data = response.read(limit + 1)
        build.require(len(data) <= limit and (size is None or len(data) == size)
                      and build.sha(data) == entry["sha256"], "download size or digest differs: " + url)
        path = output / destination
        path.write_bytes(data)
        report["downloads"].append({"url": url, **build.loader.identity(path)})
        return data

    try:
        original = fetch(record["bootstrap_original"], "prng_random.original.c")
        patch_entry = record["bootstrap_patch"]
        patch = fetch(patch_entry, "source-corecrypto14-bootstrap.patch")
        fetch({"repository": patch_entry["repository"], "commit": patch_entry["commit"],
               "path": patch_entry["license_path"], "sha256": patch_entry["license_sha256"]},
              "UPSTREAM-LICENSE")
        reconstructed = build.apply_bootstrap_append(original, patch)
        build.require(build.sha(reconstructed) == patch_entry["reconstructed_sha256"]
                      == build.PINS["bootstrap_source"], "reconstructed bootstrap differs")
        source = output / "prng_random.c"
        source.write_bytes(reconstructed)
        report.update(status="prepared", source=build.loader.identity(source),
                      original_source_prefix_preserved=reconstructed.startswith(original),
                      patch_applied_with_exact_end_of_file_context=True)
        return report
    except Exception as error:
        report.update(status="failed", error=str(error))
        raise
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, metavar="NEW_DIR")
    args = parser.parse_args(argv)
    try:
        output = args.output.absolute()
        build.require(not output.resolve().is_relative_to(build.ROOT), "output must be outside the source repository")
        report = prepare(output)
    except (OSError, ValueError, KeyError, build.BuildError) as error:
        print("ERROR: " + str(error), file=sys.stderr)
        return 1
    print("PASS: pinned original, append patch, license, and reconstructed bootstrap")
    print("ROUTE_A_RETAINED_STARTUP_SOURCE=" + report["source"]["path"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
