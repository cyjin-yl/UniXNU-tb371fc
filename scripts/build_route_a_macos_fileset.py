#!/usr/bin/env python3
"""Bind the target macOS security providers to its independent ordinary kernel.

The mac17j collection retains names in the kernel and kexts, so its own symbols
supply the pairing input. No iPad map, provider payload or runtime qualification
is inherited. Emission and DarwinBoot loading do not execute a provider.

The same build's vma2 (VirtualMac2,1) collection is the second pinned source,
for the QEMU M1 lane only; it is named too. Each source keeps its own reviewed
AMFI ABI. A native image with provider imports still needs an approved
contract bound to the chosen source.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import resource
import time
from types import SimpleNamespace

import build_route_a_corecrypto as crypto
import build_route_a_fileset as fileset
import relink_route_a_fileset as relink
from load_route_a_fileset import run as load_collection
from route_a import ROOT as TARGET_ROOT, target_record
from route_a_fileset_native import metadata, require

KERNELCACHES = {
    "mac17j": fileset.MACOS_AMFI_SOURCE_SHA256,   # the tablet
    "vma2": fileset.VMA2_AMFI_SOURCE_SHA256,      # the QEMU M1 lane
}
DEFAULT_ROOTS = ("com.apple.security.AppleImage4",)


def early_security(roots, enabled, collection):
    if not enabled:
        return None
    require(fileset.AMFI_PROVIDER in roots,
            "--early-amfi requires the actual AMFI provider as an explicit root")
    profile = fileset.MACOS_AMFI_PROFILES[KERNELCACHES[collection]]
    return {fileset.AMFI_PROVIDER: profile["initializer"]}


def admit_native(path):
    """Keep source-build identity and genuine linker metadata together."""
    record = json.loads(path.read_text())
    require(record.get("schema") == "route-a-fileset-native-link-v1" and
            record.get("status") == "relinked_with_fileset_metadata" and
            record.get("kernel_profile") == "macos27" and
            record.get("input_recheck", {}).get("unchanged") is True,
            "native input is not an independently relinked macOS fileset input")
    relink.verify(record["source_report"])
    source = json.loads(Path(record["source_report"]["path"]).read_text())
    relink.macos_link_command(source)
    require(record.get("source_kernel") == source.get("kernel"),
            "native relink names a different macOS source kernel")
    relink.verify(source["kernel"])
    relink.verify(record["kernel"])
    relink.verify(record["link_map"])
    relink.verify(source["platform_report"])
    relink.verify(source["runtime_candidate"])
    from build_route_a_macos_platform import verify_linked_platform
    from build_route_a_macos_startup import recompiled_sleh
    actual_platform = verify_linked_platform(
        Path(record["kernel"]["path"]), Path(record["link_map"]["path"]),
        Path(source["platform_report"]["path"]), Path(source["runtime_candidate"]["path"]),
        recompiled_sleh=recompiled_sleh(source))
    require(crypto.safe_json(actual_platform) == crypto.safe_json(record.get("platform_link_verification")),
            "native fileset kernel differs from its verified platform artifacts")
    raw = Path(record["kernel"]["path"]).read_bytes()
    require(metadata(raw) == record.get("metadata"), "native linker metadata changed")
    owner = crypto.retained_startup_native_contract(raw)
    require(owner.get("required") is True and crypto.safe_json(owner) == crypto.safe_json(record.get("retained_startup")),
            "native relink lacks its actual retained-provider startup calls")
    return record, raw


def target_input(kernelcache, manifest):
    target = target_record("macos27", manifest)
    require((target["version"], target["build"]) == ("27.3", "26C5035r"),
            "macOS target changed without reviewing the provider source")
    identity = relink.identity(kernelcache)
    names = [name for name, digest in KERNELCACHES.items() if digest == identity["sha256"]]
    require(len(names) == 1,
            "provider source is not the fixed 26C5035r mac17j or vma2 collection")
    return target, dict(identity, collection=names[0])


def named_mapping(raw, native, modules):
    """Use the fixed named-collection API, never the stripped-image matcher."""
    names = modules["fileset_names"]
    require(names.symbol_bearing(raw, entry_name="com.apple.kernel", minimum=4000),
            "target macOS kernel does not carry the required original symbols")
    mapping = names.match_by_names(raw, native, entry_name="com.apple.kernel")
    require(mapping.get("method") == "symbol-names", "macOS pairing did not use the named target's symbols")
    return mapping


def check_named_mapping(mapping, raw, native, modules):
    """Bind a saved name map to the same two images and fixed name matcher."""
    require(isinstance(mapping, dict) and mapping.get("method") == "symbol-names",
            "supplied macOS map is not a symbol-names pairing")
    require(mapping.get("inputs") == {
                "kernelcache_sha256": hashlib.sha256(raw).hexdigest(),
                "native_sha256": hashlib.sha256(native).hexdigest(),
                "entry": "com.apple.kernel"},
            "supplied macOS map belongs to another collection, native kernel or entry")
    require(mapping.get("matcher_version") == modules["fileset_match"].MATCHER_VERSION and
            mapping.get("matcher_signature") == modules["fileset_names"].names_signature(),
            "supplied macOS map predates the fixed named matcher")
    return mapping


def run(args):
    out = crypto.fresh(args.output)
    report = dict(schema="route-a-macos-fileset-v1", status="preparing", started=time.time(),
                  candidate_written=False, kernel_executed=False, image4_registration_verified=False,
                  provider_runtime_verified=False, os_boot_verified=False, apple_userspace_verified=False,
                  physical_device_boot_verified=False, roots=list(args.roots or DEFAULT_ROOTS))
    frozen = {}

    def protect(path):
        current = relink.identity(Path(path).resolve(strict=True))
        previous = frozen.setdefault(current["path"], current)
        require(current == previous, "input changed before reuse: " + current["path"])
        return current

    try:
        require(1024 <= args.memory_limit_mib <= 6144, "memory limit must be between 1024 and 6144 MiB")
        resource.setrlimit(resource.RLIMIT_AS, (args.memory_limit_mib * 1024**2,) * 2)
        report["memory_limit_mib"] = args.memory_limit_mib
        report["target"], report["original_collection"] = target_input(args.kernelcache, args.build_manifest)
        early = early_security(report["roots"], getattr(args, "early_amfi", False),
                               report["original_collection"]["collection"])
        for path in (args.kernelcache, args.build_manifest, args.native_report,
                     Path(__file__), Path(relink.__file__), Path(fileset.__file__),
                     TARGET_ROOT / "configs/route-a-targets.json"):
            protect(path)
        native_report, native = admit_native(args.native_report)
        report["native_report"] = protect(args.native_report)
        report["source_build_report"] = protect(native_report["source_report"]["path"])
        report["native_kernel"] = protect(native_report["kernel"]["path"])
        report["retained_startup"] = native_report["retained_startup"]
        modules = fileset.load_upstream(args.xnuprelink)
        for name in fileset.PINS:
            protect(args.xnuprelink / name)
        raw = args.kernelcache.read_bytes()
        if getattr(args, "map", None) is not None:
            report["mapping_input"] = protect(args.map)
            print("Reusing the exact-input macOS name map", flush=True)
            mapping = check_named_mapping(json.loads(args.map.read_text()), raw, native, modules)
            report["mapping_reused"] = True
        else:
            print("Pairing the named macOS target with its independent ordinary kernel", flush=True)
            mapping = named_mapping(raw, native, modules)
            report["mapping_reused"] = False
        crypto.save(out / "map.json", mapping)
        report["mapping"] = relink.identity(out / "map.json")
        report["mapping_stats"] = mapping["stats"]
        report["mapping_source"] = "target collection's own named kernel and kexts; no external reference image"
        print("Converting and emitting the selected macOS provider closure", flush=True)
        candidate, emission = fileset.emit(raw, native, mapping, report["roots"], args.xnuprelink,
                                           early_security_init=early,
                                           native_provider_contract=(args.native_provider_contract.read_bytes()
                                                                     if args.native_provider_contract else None))
        crypto.save(out / "emission.json", emission)
        report["emission"] = relink.identity(out / "emission.json")
        report["status"] = emission["status"]
        report["closure"] = emission["closure"]
        if candidate is None:
            return report
        image = out / "kernelcache.macos.plain.macho"
        image.write_bytes(candidate)
        if isinstance(native_report.get("first_light_symbols"), list) and native_report["first_light_symbols"]:
            kc_img = modules["fileset_names"].Image(candidate)
            kc_entry = modules["fileset_names"].Image(candidate, kc_img.entries["com.apple.kernel"][1])
            kc_syms = modules["fileset_names"].external_definitions(kc_entry)
            missing = [s for s in native_report["first_light_symbols"] if s not in kc_syms]
            require(not missing, "final MH_FILESET lost first-light symbols: " + ", ".join(missing))
            report["first_light_symbols_verified"] = list(native_report["first_light_symbols"])
        report["collection"] = relink.identity(image)
        report["candidate_written"] = True
        emission.update(candidate_written=True, output=str(image))
        crypto.save(out / "emission.json", emission)
        report["emission"] = relink.identity(out / "emission.json")
        print("Loading the emitted collection with the production DarwinBoot copy loop", flush=True)
        loaded = load_collection(SimpleNamespace(output=out / "ordinary-loader", kernelcache=image,
                                                 sources=args.loader_sources, cc=args.cc))
        report["loader_report"] = relink.identity(out / "ordinary-loader/report.json")
        require(loaded["status"] == "fileset_loaded", "ordinary loader failed: " + loaded.get("error", "unknown"))
        report["loaded_image"] = relink.identity(out / "ordinary-loader/kernel.load.bin")
        report["status"] = "emitted-and-loaded"
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}")
    finally:
        changed = []
        for path, expected in frozen.items():
            try:
                if relink.identity(path) != expected:
                    changed.append(path)
            except OSError:
                changed.append(path)
        report["inputs"] = list(frozen.values())
        report["input_recheck"] = dict(unchanged=not changed, changed=changed)
        if changed:
            report.update(status="failed", error="declared inputs changed during collection emission")
        report["finished"] = time.time()
        report["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        crypto.save(out / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernelcache", "build-manifest", "native-report", "xnuprelink", "loader-sources", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--root", dest="roots", action="append",
                        help="explicit provider roots; defaults to the real AppleImage4 provider")
    parser.add_argument("--map", type=Path,
                        help="reuse a fixed-matcher name map for these exact original and native images")
    parser.add_argument("--early-amfi", action="store_true",
                        help="invoke the reviewed macOS AMFI int wrapper through the existing security startup owner")
    parser.add_argument("--native-provider-contract", type=Path,
                        help="contract.json of the native display increment (route_a_native_display.py)")
    parser.add_argument("--memory-limit-mib", type=int, default=6144)
    parser.add_argument("--cc", default="cc")
    report = run(parser.parse_args())
    print(json.dumps({key: report.get(key) for key in ("status", "error", "closure", "collection")}, indent=2))
    return report["status"] != "emitted-and-loaded"


if __name__ == "__main__":
    raise SystemExit(main())
