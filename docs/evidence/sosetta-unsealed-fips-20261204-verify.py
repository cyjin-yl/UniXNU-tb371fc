#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Verify a complete offline cache that explicitly preserves two unsealed variants.

Usage: --run-dir DIR --input-dir DIR --repo DIR --tested-commit SHA
DIR contains complete-cache/, translation-report.json, command.json, run-status.json.
This rehashes all original files, reconstructs the pinned historical input manifest,
and checks every output page/hash independently of Rust. It writes a new summary
only; cache inputs/outputs and historical evidence are read-only.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time

MAIN = "dyld_shared_cache_arm64e"
INPUT_MANIFEST_SHA256 = "acccaa38264907571f691acc1f29bec0dd11d93616313e57d37bc30c6cb4274c"
INPUT_GENERATOR = "docs/evidence/sosetta-cache-input-manifest-20261203.py"
INPUT_GENERATOR_SHA256 = "649853ea1a45db7541bcee962b3d4020b773344b24b0dca9899cfc337e4e0b50"
PRESERVED = {"/usr/lib/system/libcorecrypto_noasm.dylib", "/usr/lib/system/libcorecrypto_trace.dylib"}
MAIN_FIPS = "/usr/lib/system/libcorecrypto.dylib"
POLICY = "preserve_known_apple_variants"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--tested-commit", required=True)
    args = parser.parse_args()
    started = time.monotonic()
    helper_path = args.repo / "docs/evidence/sosetta-cache-snapshot-20261203-verify.py"
    spec = importlib.util.spec_from_file_location("cache_snapshot_verifier", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    require, load = helper.require, helper.load_json
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=args.repo, text=True).strip()
            == args.tested_commit, "tested repository HEAD differs")
    sys.path.insert(0, str(args.repo / "scripts"))
    from arm64_lowering.pipeline import validated_code_directory, verify_code_pages

    base, output = args.run_dir, args.run_dir / "complete-cache"
    status, command = load(base / "run-status.json"), load(base / "command.json")
    require(status["state"] == "finished" and status["exit_code"] == 0, "translation did not complete successfully")
    require(command["source_commit"] == args.tested_commit, "command source differs")
    require(command["binary_sha256"] == hashlib.sha256(Path(command["command"][0]).read_bytes()).hexdigest(), "binary changed")
    require(command["os_boot_verified"] is False and command["runtime_qualified"] is False, "command overclaims runtime")
    report = load(base / "translation-report.json")
    manifest = load(output / "sosetta-cache-manifest.json")
    require(load(output / "sosetta-translation-report.json") == report, "embedded translation report differs")
    require(report["complete_cache_manifest"] == manifest and report["complete_cache"] is True, "complete manifest differs")
    require(report["engine"] == "sosetta-rust" and report["proof_engine"] == "shared-cache-audit-v1", "engine identity")
    for item in [report, manifest]:
        require(item["apply_pauth"] is True and item["os_boot_verified"] is False, "translation/qualification flags")
        require(item["unsealed_fips_policy"] == POLICY and item["preserved_unsealed_fips"] == 2, "preservation policy/count")

    # Reconstruct the generator's exact serialization; do not trust the output
    # manifest as the authority for the original bytes.
    main_bytes = (args.input_dir / MAIN).read_bytes()
    at, count = struct.unpack_from("<II", main_bytes, 0x188)
    names = [MAIN] + [MAIN + main_bytes[at + 56*i + 24:at + 56*i + 56].split(b"\0", 1)[0].decode("ascii") for i in range(count)]
    names += sorted(p.name for p in args.input_dir.iterdir() if p.name not in names)
    require(len(names) == 78 and len(set(names)) == 78 and all(Path(n).name == n for n in names), "input inventory")
    at, count = struct.unpack_from("<II", main_bytes, 0x1C0)
    history_images = []
    for i in range(count):
        address, _, _, off = struct.unpack_from("<QQQI", main_bytes, at + 32*i)
        history_images.append(dict(address=hex(address), path=main_bytes[off:main_bytes.find(b"\0", off)].decode()))
    require(len(history_images) == 4654, "input image count")
    history, generations, input_cdhashes = [], [], {}
    for index, name in enumerate(names):
        path = args.input_dir / name
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            before = helper.generation(handle)
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode), f"{name}: non-regular source")
            history.append(dict(index=index, name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(), uuid=data[0x58:0x68].hex()))
            off, size = struct.unpack_from("<QQ", data, 0x28)
            directory = validated_code_directory(data, dict(offset=off, size=size))
            input_cdhashes[name] = hashlib.sha256(data[directory["at"]:directory["at"]+directory["length"]]).hexdigest()[:40]
            require(helper.generation(handle) == before, f"{name}: input changed while hashing")
            generations.append((path, before))
    encoded = json.dumps(dict(schema="sosetta-cache-input-manifest-v1", files=history, images=history_images), indent=1) + "\n"
    require(hashlib.sha256(encoded.encode()).hexdigest() == INPUT_MANIFEST_SHA256, "rehashed original cache differs from pinned history")
    print("verified all 78 original file hashes against pinned historical manifest", flush=True)

    images = helper.indexed(report["images"], "path", "image")
    subcaches = helper.indexed(report["subcaches"], "filename", "subcache")
    require(set(images) == {i["path"] for i in history_images}, "an image was excluded or invented")
    require(report["images_processed"] == report["image_count_total"] == 4654, "processed image count")
    require(report["subcache_count_total"] == manifest["cache_files"] == 78, "file count")
    require(report["subcaches_modified"] == len(subcaches) and set(subcaches) <= set(names), "modified file count/names")
    require(manifest["images_considered"] == 4654 and manifest["files_preserved"] == 78-len(subcaches), "manifest processing counts")
    require(manifest["schema"] == "sosetta-complete-cache-v1" and manifest["fips_seals_updated"] == 1, "manifest FIPS/schema")
    rows = manifest["files"]
    require([r["name"] for r in rows] == names and [r["index"] for r in rows] == list(range(78)), "manifest order/inventory")
    require({p.name for p in output.iterdir()} == set(names) | helper.SIDECARS, "output directory inventory")
    require(all(stat.S_ISREG(p.lstat().st_mode) for p in output.iterdir()), "non-regular output")
    verified_files, pages, output_bytes = [], 0, 0
    for old, row in zip(history, rows):
        name, path = old["name"], output / old["name"]
        require(row["input_sha256"] == old["sha256"] and row["bytes"] == old["size"], f"{name}: original identity")
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            before = helper.generation(handle)
            require(len(data) == row["bytes"] and data[0x58:0x68].hex() == old["uuid"], f"{name}: size/UUID")
            off, size = struct.unpack_from("<QQ", data, 0x28)
            require(off+size == len(data), f"{name}: signature does not end at EOF")
            checked = verify_code_pages(data, dict(offset=off, size=size))
            digest = hashlib.sha256(data).hexdigest()
            require(digest == row["output_sha256"] and checked["cdhash"] == row["cdhash"]
                    and checked["code_pages_verified"] == row["code_pages_verified"], f"{name}: output hash/pages")
            require(row["translated"] == (name in subcaches), f"{name}: modification membership")
            if name in subcaches:
                sc = subcaches[name]
                require(sc["verified"] is True and sc["index"] == row["index"] and sc["output_sha256"] == digest
                        and sc["new_cdhash"] == checked["cdhash"] and sc["pages_verified"] == checked["code_pages_verified"]
                        and sc["original_cdhash"] == input_cdhashes[name]
                        and sc["page_size"] == 1 << checked["code_page_shift"], f"{name}: translated report differs")
            else:
                require(digest == old["sha256"], f"{name}: unmodified file changed")
            require(helper.generation(handle) == before, f"{name}: output changed while verifying")
            generations.append((path, before))
            verified_files.append(dict(row, python_sha256=digest, python_cdhash=checked["cdhash"], python_code_pages_verified=checked["code_pages_verified"]))
            pages += checked["code_pages_verified"]
            output_bytes += len(data)
        print(f"verified {len(verified_files)}/78 output files", flush=True)
    require(pages == manifest["code_pages_verified"] and output_bytes == manifest["output_bytes"], "manifest totals")

    # These mappings touch only geometry and the three FIPS objects. Full-file
    # hashes above release each mapping immediately to keep verification RSS low.
    with ExitStack() as stack:
        observations = []
        for directory in [args.input_dir, output]:
            mapped = {}
            for name in names:
                handle = stack.enter_context((directory / name).open("rb"))
                mapped[name] = stack.enter_context(mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ))
            geometry = helper.CacheGeometry(mapped, history, history_images)
            observations.append(helper.indexed(geometry.fips_observations(), "path", "FIPS object"))
        original, converted = observations
        require(set(original) == set(converted) == PRESERVED | {MAIN_FIPS}, "FIPS inventory")
        for path in PRESERVED | {MAIN_FIPS}:
            before, after = original[path], converted[path]
            for key in ["file", "header_address", "header_sha256", "text_address", "text_section_offset", "text_file_offset", "text_size", "field_address", "field_offset", "field_size"]:
                require(before[key] == after[key], f"{path}: structural field changed: {key}")
            require(before["instruction_sections"] != after["instruction_sections"], f"{path}: instruction bytes were excluded")
            if path in PRESERVED:
                require(before["stored_hmac"] == after["stored_hmac"], f"{path}: original seal was replaced")
                for item in [before, after]:
                    require(item["header_relative_matches"] is False and item["vm_hmac_matches"] is False
                            and item.get("consumer_read_error") is None and item["consumer_hmac_matches"] is False, f"{path}: integrity failure changed")
                require(images[path]["fips_treatment"] == "preserved_unsealed"
                        and images[path]["fips_integrity"] == "hmac_mismatch_preserved"
                        and images[path]["fips_hmac_resealed"] is False, f"{path}: misleading treatment")
            else:
                require(before["header_relative_matches"] is True and before["consumer_hmac_matches"] is True
                        and after["header_relative_matches"] is True and after["consumer_hmac_matches"] is True
                        and before["stored_hmac"] != after["stored_hmac"], "main FIPS contract/reseal")
                require(images[path]["fips_treatment"] == "resealed" and images[path]["fips_hmac_resealed"] is True, "main FIPS report")
    for path, before in generations:
        with path.open("rb") as handle:
            require(helper.generation(handle) == before, f"{path.name}: changed during verification")

    for total, image_key, file_key in [("total_pauth_edits", "pauth_edits", "pauth_edits"),
            ("total_sosetta_inline", "inline_lowered", "sosetta_inline"), ("total_sosetta_islands", "islands_lowered", "sosetta_islands"),
            ("total_fips_seals", "fips_hmac_resealed", "fips_seals_updated")]:
        require(report[total] == sum(i[image_key] for i in images.values()) == sum(f[file_key] for f in subcaches.values()), f"{total}: count sums")
    for key in ["by_rule", "retained_by_feature", "retained_runtime_tiers"]:
        require(helper.sum_maps(images.values(), key) == report[key], f"{key}: count sums")
    require(report["total_fips_seals"] == 1 and sum(i["fips_treatment"] == "preserved_unsealed" for i in images.values()) == 2, "FIPS counts")
    require(report["total_stub_island_edits"] == sum(f["stub_island_edits"] for f in subcaches.values()), "stub count sum")
    require(report["code_closure"]["closed"] is True, "complete image closure is open")
    result = dict(schema="sosetta-unsealed-fips-complete-bundle-verification-v1", date_utc=datetime.now(timezone.utc).date().isoformat(),
        tested_commit=args.tested_commit, binary_sha256=command["binary_sha256"], passed=True,
        scope="complete offline file bundle with two explicitly preserved integrity failures; runtime not qualified",
        complete_file_bundle_verified=True, cache_files_verified=78, input_files_sha256_verified=78, images_processed=4654,
        input_manifest_sha256=INPUT_MANIFEST_SHA256, input_manifest_generator=INPUT_GENERATOR,
        input_manifest_generator_sha256=INPUT_GENERATOR_SHA256, code_pages_verified=pages, total_output_bytes=output_bytes,
        translation_report_sha256=hashlib.sha256((base/"translation-report.json").read_bytes()).hexdigest(),
        verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        geometry_verifier_sha256=hashlib.sha256(helper_path.read_bytes()).hexdigest(),
        code_page_verifier_sha256=hashlib.sha256((args.repo/"scripts/arm64_lowering/pipeline.py").read_bytes()).hexdigest(),
        original_fips=original, converted_fips=converted, preserved_unsealed_fips=2, total_fips_seals=1,
        metrics=status, verification_seconds=time.monotonic()-started, files=verified_files,
        fips_self_tests_executed=False, fips_qualification_verified=False, native_runtime_qualified=False,
        os_boot_verified=False, apple_userspace_verified=False, physical_device_executed=False, cms_or_apple_trust_verified=False)
    with (base/"independent-verification.json").open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ["files", "original_fips", "converted_fips"]}, indent=2), flush=True)


if __name__ == "__main__":
    main()
