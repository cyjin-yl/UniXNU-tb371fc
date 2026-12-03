#!/usr/bin/env python3
"""Rebuild the qualified iOS provider collection around a refreshed XNU link.

Uses the existing strict matcher, provider importer, final HMAC verification,
and DarwinBoot copy loop. No guest runs and no Apple userspace claim is made.
The three original reference inputs are the same qualified collection inputs;
mapping is recomputed for the new native kernel, never reused by address.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import resource
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace


INPUT_DIGESTS = {
    "kernelcache": "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a",
    "reference": "bf06b15f09feeefb841ef04b31164e4d12ec87edeaa5f1a439b55f3f149c0e38",
    "additional_reference": "753f8c8cf712ed2250feeb813096a5b8645844c2c5bb0a895d34c84c09d88916",
}
ROOTS = ["com.apple.security.AppleImage4", "com.apple.driver.AppleMobileFileIntegrity",
         "com.apple.security.Image4", "com.apple.filesystems.apfs",
         "com.apple.kec.pthread", "com.apple.iokit.IOStorageFamily"]


def identity(path):
    path = Path(path)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema="route-a-sosetta-fileset-refresh-v1", status="preparing", started=time.time(),
                  kernel_executed=False, os_boot_verified=False, apple_userspace_verified=False,
                  physical_device_tested=False, roots=ROOTS, runner=identity(Path(__file__).resolve()))
    try:
        resource.setrlimit(resource.RLIMIT_AS, (args.memory_limit_mib * 1024**2,) * 2)
        report["memory_limit_mib"] = args.memory_limit_mib
        native_report = json.loads(args.native_report.read_text())
        require(native_report.get("schema") == "route-a-sosetta-retained-kernel-refresh-v1" and
                native_report.get("status") == "linked-and-validated" and native_report.get("native_gicv3") is True,
                "native input is not a validated board refresh")
        native_path = Path(native_report["kernel"]["path"])
        require(identity(native_path) == native_report["kernel"], "native kernel changed after link validation")
        report["native_build_report"] = identity(args.native_report)
        report["native_kernel"] = identity(native_path)
        report["inputs"] = {}
        for name, expected in INPUT_DIGESTS.items():
            item = identity(getattr(args, name))
            require(item["sha256"] == expected, "original collection input differs: " + name)
            report["inputs"][name] = item
        commit = subprocess.check_output(["git", "-C", str(args.source_root), "rev-parse", args.source_commit], text=True).strip()
        require(commit == native_report["source_commit"], "kernel and collection implementation commits differ")
        report["source_commit"] = commit
        snapshot = out / "source"
        snapshot.mkdir()
        archive = subprocess.check_output(["git", "-C", str(args.source_root), "archive", commit])
        with tarfile.open(fileobj=io.BytesIO(archive)) as contents:
            contents.extractall(snapshot, filter="data")
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(snapshot / "scripts"))
        import build_route_a_fileset as fileset
        from load_route_a_fileset import run as load
        from arm64_lowering import pacga
        require(pacga.ROOT == snapshot, "PACGA admission was not loaded from the frozen source commit")
        report["pacga_runtime_binding"] = pacga.runtime_kernel(native_path)
        require(report["pacga_runtime_binding"] == native_report.get("pacga_runtime_binding"),
                "native build report lacks the same strict PACGA runtime binding")
        modules = fileset.load_upstream(args.xnuprelink)
        matching = modules["fileset_match"]
        original_match = matching.match_images

        def match_images(*positional, **keywords):
            result = original_match(*positional, **keywords)
            if keywords.get("native_entry") is not None:
                name = "reference-map-" + result["inputs"]["native_sha256"][:8] + ".json"
                (out / name).write_text(json.dumps(result, indent=2) + "\n")
            return result

        matching.match_images = match_images
        raw = args.kernelcache.read_bytes()
        native = native_path.read_bytes()
        reference = args.reference.read_bytes()
        additional = args.additional_reference.read_bytes()
        contract = args.native_provider_contract.read_bytes()
        report["inputs"]["native_provider_contract"] = identity(args.native_provider_contract)
        print("Recomputing original-provider bindings for the refreshed native kernel", flush=True)
        mapping = match_images(raw, native, reference_data=reference, pure_leaves=False,
                               additional_reference_data=[additional])
        (out / "map.json").write_text(json.dumps(mapping, indent=2) + "\n")
        report["mapping_stats"] = mapping["stats"]
        print("Mapping completed", mapping["stats"], flush=True)
        image, emission = fileset.emit(raw, native, mapping, ROOTS, args.xnuprelink,
                                      early_security_init={fileset.AMFI_PROVIDER: fileset.AMFI_INITIALIZER},
                                      native_provider_contract=contract)
        (out / "emission.json").write_text(json.dumps(emission, indent=2) + "\n")
        report["status"] = emission["status"]
        report["emitted_bytes"] = len(image) if image is not None else 0
        require(image is not None and emission["status"] == "emitted_plain_fileset",
                "strict collection emission blocked: " + emission["status"])
        candidate = out / "kernelcache.plain.macho"
        candidate.write_bytes(image)
        report["collection"] = identity(candidate)
        emission.update(candidate_written=True, output=str(candidate))
        (out / "emission.json").write_text(json.dumps(emission, indent=2) + "\n")
        print("Collection emitted; verifying the ordinary DarwinBoot copy loop", flush=True)
        loaded = load(SimpleNamespace(output=out / "ordinary-loader", kernelcache=candidate,
                                      sources=args.loader_sources, cc=args.cc))
        report["ordinary_loader"] = loaded
        require(loaded["status"] == "fileset_loaded", "ordinary loader failed: " + loaded.get("error", "unknown"))
        report["status"] = "emitted-and-loaded"
        report["loaded_image"] = identity(out / "ordinary-loader/kernel.load.bin")
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        report["finished"] = time.time()
        report["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({key: report[key] for key in ("status", "error", "emitted_bytes", "peak_rss_bytes") if key in report}, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-report", "kernelcache", "reference", "additional-reference", "xnuprelink",
                 "native-provider-contract", "loader-sources", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--source-commit", default="HEAD")
    parser.add_argument("--memory-limit-mib", type=int, default=6144)
    parser.add_argument("--cc", default="cc")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
