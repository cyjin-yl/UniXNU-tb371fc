#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Reproduce the 2026-12-03 cache output verification.

Run with --base WORKDIR --history INITIAL_INPUT_JSON --mode complete|subset
--run NAME --tested-commit SHA. WORKDIR contains repo/, NAME/, NAME.json and
NAME.metrics.json. --input-dir defaults to the input/ sibling of the historical
manifest's parent directory.

Only stdlib and the retained Python CodeDirectory verifier are used.
Both modes read the original input directory and verify its historical file
hashes. An in-memory input/output view is used only for validation; no
complete cache is assembled or published.
"""
import argparse
import bisect
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import hmac
import json
import mmap
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time

MAIN = "dyld_shared_cache_arm64e"
SIDECARS = {"sosetta-cache-manifest.json", "sosetta-translation-report.json"}
FIPS_SOURCE = "https://github.com/apple/corecrypto/blob/9612a959abb6eac0aac3ee6a7245c46365c9d81b/cc_fips/src/fipspost_get_hmac.c"
FIPS_SOURCE_SHA256 = "d8606cf40439811b1ce5d91b21223ab0823d18f2f1f106900f0a345984e07ea2"
BLOCKED = {"/usr/lib/system/libcorecrypto_noasm.dylib", "/usr/lib/system/libcorecrypto_trace.dylib"}
FIPS_IMAGES = BLOCKED | {"/usr/lib/system/libcorecrypto.dylib"}
EXCLUDED_FIPS_OWNED_FIELDS = (
    "path", "file", "header_address", "header_sha256", "instruction_sections",
    "text_address", "text_section_offset", "text_file_offset", "text_size",
    "field_address", "field_offset", "field_size", "stored_hmac", "vm_hmac", "vm_hmac_matches",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_excluded_fips(original, observed):
    """Compare bytes owned by an excluded image, not its erroneous read range."""
    path = original["path"]
    require(path in BLOCKED, f"{path}: unexpected excluded FIPS identity")
    for key in EXCLUDED_FIPS_OWNED_FIELDS:
        require(observed[key] == original[key], f"{path}: excluded owned field changed: {key}")
    require(original["header_relative_matches"] is False and observed["header_relative_matches"] is False,
            f"{path}: excluded FIPS offset mismatch was removed")
    # A bad header+offset may refer to another image that was legitimately
    # translated. Its consumer_hmac and consumer_read_error are observations,
    # not hashes of bytes this excluded image owns. The offset mismatch above
    # continues to block qualification even if the observed HMAC now matches.


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def indexed(rows, key, label):
    result = {}
    for row in rows:
        require(row[key] not in result, f"duplicate {label}: {row[key]}")
        result[row[key]] = row
    return result


def sum_maps(rows, key):
    result = {}
    for row in rows:
        for name, value in row[key].items():
            require(isinstance(name, str) and type(value) is int and value >= 0, f"invalid {key} count")
            result[name] = result.get(name, 0) + value
    return result


def generation(handle):
    value = os.fstat(handle.fileno())
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def bounded(data, offset, size, label):
    require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset, f"{label} leaves file")


class CacheGeometry:
    """Independent bounded mapping, inventory, and section parser; no CFG code."""
    def __init__(self, data_by_name, rows, history_images):
        self.data, self.regions = data_by_name, []
        self.names = [row["name"] for row in rows]
        for name in self.names:
            data = self.data[name]
            bounded(data, 0, 0x1C8, name)
            require(data[:16].startswith(b"dyld_v1") and data[:16].rstrip(b"\0").endswith(b"arm64e"), f"{name}: cache magic")
            offset, count = struct.unpack_from("<II", data, 0x10)
            require(offset >= 0x1C8 and count > 0, f"{name}: mapping header")
            bounded(data, offset, count * 32, "mapping table")
            signature = struct.unpack_from("<Q", data, 0x28)[0]
            occupied = []
            for row in range(count):
                address, size, fileoff, maxprot, initprot = struct.unpack_from("<QQQII", data, offset + row * 32)
                require(size > 0 and address + size <= 1 << 64 and fileoff + size <= signature, f"{name}: mapping extent")
                require(initprot & ~maxprot == 0, f"{name}: mapping protections")
                bounded(data, fileoff, size, "mapping")
                occupied.append((fileoff, fileoff + size))
                self.regions.append((address, address + size, name, fileoff))
            occupied.sort()
            require(all(a[1] <= b[0] for a, b in zip(occupied, occupied[1:])), f"{name}: file mapping overlap")
        self.regions.sort()
        require(all(a[1] <= b[0] for a, b in zip(self.regions, self.regions[1:])), "VM mapping overlap")
        self.starts = [row[0] for row in self.regions]
        main = self.data[MAIN]
        offset, count = struct.unpack_from("<II", main, 0x188)
        bounded(main, offset, count * 56, "subcache table")
        declared = [MAIN]
        for row in range(count):
            at = offset + row * 56
            raw = main[at + 24:at + 56]
            require(b"\0" in raw, "unterminated subcache suffix")
            suffix = raw.split(b"\0", 1)[0].decode("ascii")
            require(suffix.startswith(".") and suffix not in (".", "..") and "/" not in suffix and "\\" not in suffix, "invalid subcache suffix")
            name = MAIN + suffix
            require(name in self.data and name not in declared, "undeclared/duplicate subcache")
            require(self.data[name][0x58:0x68] == main[at:at + 16], f"{name}: subcache UUID")
            declared.append(name)
        require(declared == self.names, "manifest order/inventory differs from cache header")
        offset, count = struct.unpack_from("<II", main, 0x1C0)
        bounded(main, offset, count * 32, "image table")
        self.images = []
        for row in range(count):
            address, _, _, pathoff = struct.unpack_from("<QQQI", main, offset + row * 32)
            bounded(main, pathoff, 1, "image path")
            end = main.find(b"\0", pathoff)
            require(end > pathoff, "unterminated/empty image path")
            self.images.append((address, main[pathoff:end].decode("utf-8")))
        require(len({a for a, _ in self.images}) == count and len({p for _, p in self.images}) == count, "duplicate image address/path")
        require(set(self.images) == {(int(row["address"], 0), row["path"]) for row in history_images}, "output image inventory differs from history")

    def locate(self, address, size):
        index = bisect.bisect_right(self.starts, address) - 1
        require(index >= 0, f"unmapped address {address:#x}")
        low, high, name, fileoff = self.regions[index]
        require(0 <= size and low <= address < high and size <= high - address, "cache read crosses mapping")
        return name, fileoff + address - low

    def read(self, address, size):
        name, offset = self.locate(address, size)
        return self.data[name][offset:offset + size]

    def digest(self, address, size, *, hmac_key=None):
        name, offset = self.locate(address, size)
        digest = hashlib.sha256() if hmac_key is None else hmac.new(hmac_key, digestmod="sha256")
        for at in range(offset, offset + size, 65536):
            digest.update(self.data[name][at:min(at + 65536, offset + size)])
        return digest.hexdigest()

    def fips_observations(self):
        seals = []
        for address, path in self.images:
            magic, cpu, _, filetype, count, command_bytes = struct.unpack("<6I", self.read(address, 24))
            require(magic == 0xFEEDFACF and cpu == 0x0100000C and filetype in (2, 6, 7, 8), f"{path}: Mach-O identity")
            require(command_bytes % 8 == 0 and count <= command_bytes // 8, f"{path}: command geometry")
            commands = self.read(address + 32, command_bytes)
            at, sections, segments = 0, [], set()
            for _ in range(count):
                bounded(commands, at, 8, "load command")
                command, size = struct.unpack_from("<II", commands, at)
                require(size >= 8 and size % 8 == 0, f"{path}: invalid command size")
                bounded(commands, at, size, "load command")
                if command == 0x19:
                    require(size >= 72, f"{path}: truncated segment")
                    segment = commands[at + 8:at + 24].split(b"\0", 1)[0].decode("utf-8")
                    vmaddr, vmsize = struct.unpack_from("<QQ", commands, at + 24)
                    nsects = struct.unpack_from("<I", commands, at + 64)[0]
                    require(segment not in segments and vmaddr + vmsize <= 1 << 64 and size == 72 + nsects * 80, f"{path}: segment/section table")
                    segments.add(segment)
                    for row in range(nsects):
                        pos = at + 72 + row * 80
                        name = commands[pos:pos + 16].split(b"\0", 1)[0].decode("utf-8")
                        start, length, offset = struct.unpack_from("<QQI", commands, pos + 32)
                        require(vmaddr <= start <= vmaddr + vmsize and length <= vmaddr + vmsize - start, f"{path}: section extent")
                        flags = struct.unpack_from("<I", commands, pos + 64)[0]
                        sections.append(dict(segment=segment, name=name, address=start, size=length, offset=offset, flags=flags))
                at += size
            require(at == len(commands), f"{path}: unconsumed commands")
            fields = [s for s in sections if s["name"] == "__fips_hmacs"]
            if not fields:
                continue
            require(len(fields) == 1 and fields[0]["size"] == 32, f"{path}: invalid FIPS field")
            texts = [s for s in sections if s["name"] == "__text" and s["segment"] in ("__TEXT", "__TEXT_EXEC")]
            require(len(texts) == 1, f"{path}: ambiguous FIPS text")
            text, field = texts[0], fields[0]
            # fipspost_get_hmac.c sets cc_dylib_in_cache=0 for !CC_KERNEL.
            # EL0 therefore reads mach_header + section.offset, even when
            # MH_DYLIB_IN_CACHE is set. Kernel-collection behavior is different.
            text_file, text_off = self.locate(text["address"], text["size"])
            field_file, field_off = self.locate(field["address"], 32)
            require(text_file == field_file, f"{path}: FIPS text and seal span files")
            require(field["address"] + 32 <= text["address"] or text["address"] + text["size"] <= field["address"], f"{path}: FIPS overlaps text")
            stored = self.data[field_file][field_off:field_off + 32].hex()
            vm_hmac = self.digest(text["address"], text["size"], hmac_key=bytes(32))
            observation = dict(path=path, file=text_file, header_address=hex(address), text_address=hex(text["address"]),
                text_section_offset=text["offset"], text_file_offset=text_off, text_size=text["size"], field_offset=field_off,
                field_address=hex(field["address"]), field_size=field["size"],
                stored_hmac=stored, vm_hmac=vm_hmac, vm_hmac_matches=hmac.compare_digest(vm_hmac, stored),
                header_relative_matches=address + text["offset"] == text["address"],
                header_sha256=hashlib.sha256(self.read(address, 32) + commands).hexdigest(),
                instruction_sections=[dict(segment=s["segment"], name=s["name"], address=hex(s["address"]), size=s["size"],
                    sha256=self.digest(s["address"], s["size"])) for s in sections if s["flags"] & 0x80000400 and s["size"]])
            try:
                consumer = self.digest(address + text["offset"], text["size"], hmac_key=bytes(32))
                observation.update(consumer_hmac=consumer, consumer_hmac_matches=hmac.compare_digest(consumer, stored))
            except ValueError as error:
                observation.update(consumer_hmac=None, consumer_hmac_matches=False, consumer_read_error=str(error))
            seals.append(observation)
        return seals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--mode", choices=("complete", "subset"), required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--tested-commit", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[A-Za-z0-9_-]+", args.run) is not None, "run must be a simple basename")
    require(re.fullmatch(r"[0-9a-f]{40}", args.tested_commit) is not None, "exact tested commit required")
    base, repo, output = args.base, args.base / "repo", args.base / args.run
    input_dir = args.input_dir or args.history.parent.parent / "input"
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == args.tested_commit, "repository HEAD differs")
    sys.path.insert(0, str(repo / "scripts"))
    from arm64_lowering.pipeline import verify_code_pages, validated_code_directory
    start = time.monotonic()
    report_path = base / f"{args.run}.json"
    report = load_json(report_path)
    expected = load_json(args.history)
    history = indexed(expected["files"], "name", "historical filename")
    history_images = indexed(expected["images"], "path", "historical image")
    all_rows = sorted(history.values(), key=lambda row: row["index"])
    require(len(history) == 78 and [r["index"] for r in all_rows] == list(range(78)), "historical file inventory")
    require(len(history_images) == 4654 and BLOCKED <= set(history_images), "historical image inventory")
    images = indexed(report["images"], "path", "reported image")
    subcaches = indexed(report["subcaches"], "filename", "reported subcache")
    selected = set(history_images) if args.mode == "complete" else set(history_images) - BLOCKED
    require(set(images) == selected, "image selection differs from the independently expected set")
    require(set(subcaches) <= set(history), "report names unknown subcache")
    require(len({row["index"] for row in subcaches.values()}) == len(subcaches), "duplicate reported subcache index")
    for name, row in subcaches.items():
        require(row["index"] == history[name]["index"], f"{name}: reported subcache index differs")
    require(report["engine"] == "sosetta-rust" and report["proof_engine"] == "shared-cache-audit-v1", "engine identity")
    require(report["apply_pauth"] is True and report["share_helpers"] is True, "translation options")
    require(report["os_boot_verified"] is False, "unexpected boot qualification")
    require(report["subcache_count_total"] == 78 and report["image_count_total"] == 4654, "total input counts")
    require(report["images_processed"] == len(selected) and report["subcaches_modified"] == len(subcaches), "processed counts")
    manifest = None
    if args.mode == "complete":
        require(report["complete_cache"] is True, "not a complete-cache report")
        manifest = load_json(output / "sosetta-cache-manifest.json")
        require(manifest == report["complete_cache_manifest"], "manifest differs from report")
        require(load_json(output / "sosetta-translation-report.json") == report, "embedded report differs")
        require(manifest["schema"] == "sosetta-complete-cache-v1" and manifest["apply_pauth"] is True
                and manifest["os_boot_verified"] is False, "complete manifest flags/schema")
        rows = manifest["files"]
        require(set(indexed(rows, "name", "manifest filename")) == set(history)
                and [r["index"] for r in rows] == list(range(78)), "complete manifest inventory")
        require(manifest["cache_files"] == 78 and manifest["images_considered"] == 4654
                and manifest["files_preserved"] == 78 - len(subcaches), "complete manifest counts")
        output_names = set(history)
        required_directory = output_names | SIDECARS
    else:
        require(report["complete_cache"] is False and report["complete_cache_manifest"] is None, "subset must not claim complete publication")
        output_names = set(subcaches)
        require(output_names, "subset produced no output files")
        required_directory = output_names
        rows = [dict(index=old["index"], name=old["name"], bytes=old["size"], input_sha256=old["sha256"],
                     output_sha256=subcaches[old["name"]]["output_sha256"], cdhash=subcaches[old["name"]]["new_cdhash"],
                     code_pages_verified=subcaches[old["name"]]["pages_verified"], translated=True)
                for old in all_rows if old["name"] in output_names]
    actual = {entry.name for entry in output.iterdir()}
    require(actual == required_directory, "output directory inventory differs from the selected publication mode")
    require(all(stat.S_ISREG((output / name).lstat().st_mode) for name in actual), "output contains symlink/non-regular file")
    files, pages, output_bytes = [], 0, 0
    with ExitStack() as stack:
        originals, mapped, generations, original_directories = {}, {}, [], {}
        for old in all_rows:
            name = old["name"]
            require(Path(name).name == name, "historical name is not a basename")
            handle = stack.enter_context((input_dir / name).open("rb"))
            before = generation(handle)
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode), f"{name}: source is not a regular file")
            data = stack.enter_context(mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ))
            require(len(data) == old["size"] and hashlib.sha256(data).hexdigest() == old["sha256"], f"{name}: original differs from history")
            require(data[0x58:0x68].hex() == old["uuid"], f"{name}: original UUID differs")
            originals[name] = data
            generations.append((handle, before, "original " + name))
            if name in subcaches:
                off, size = struct.unpack_from("<QQ", data, 0x28)
                directory = validated_code_directory(data, {"offset": off, "size": size})
                cdhash = hashlib.sha256(data[directory["at"]:directory["at"] + directory["length"]]).hexdigest()[:40]
                require(cdhash == subcaches[name]["original_cdhash"], f"{name}: original CDhash differs")
                original_directories[name] = cdhash
            if len(originals) % 16 == 0 or len(originals) == 78:
                print(f"PYTHON INPUT HASHES {len(originals)}/78", flush=True)
        original_fips = indexed(CacheGeometry(originals, all_rows, expected["images"]).fips_observations(), "path", "original FIPS object")
        require(set(original_fips) == FIPS_IMAGES, "original FIPS declarations differ from the known three-object inventory")
        valid_fips = lambda item: item["header_relative_matches"] and item["consumer_hmac_matches"]
        blocked = {path for path, item in original_fips.items() if not valid_fips(item)}
        if args.mode == "subset":
            require(blocked == BLOCKED, "original FIPS blockers differ from the two explicitly excluded images")
        else:
            require(not blocked, "complete input contains original FIPS blockers")
        for item in rows:
            name, old = item["name"], history[item["name"]]
            require(old["index"] == item["index"] and item["input_sha256"] == old["sha256"]
                    and item["bytes"] == old["size"], f"{name}: input identity differs from history")
            handle = stack.enter_context((output / name).open("rb"))
            before = generation(handle)
            data = stack.enter_context(mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ))
            mapped[name] = data
            generations.append((handle, before, "output " + name))
            require(data[0x58:0x68].hex() == old["uuid"], f"{name}: output UUID differs")
            off, size = struct.unpack_from("<QQ", data, 0x28)
            require(off + size == len(data), f"{name}: signature does not end at EOF")
            verified = verify_code_pages(data, {"offset": off, "size": size})
            digest = hashlib.sha256(data).hexdigest()
            require(digest == item["output_sha256"] and len(data) == item["bytes"], f"{name}: output SHA/size")
            require(verified["code_pages_verified"] == item["code_pages_verified"] and verified["cdhash"] == item["cdhash"], f"{name}: pages/CDhash")
            require(type(item["translated"]) is bool and item["translated"] == (name in subcaches), f"{name}: translated membership")
            if name in subcaches:
                subcache = subcaches[name]
                require(subcache["verified"] is True and subcache["index"] == item["index"], f"{name}: reported verification/index")
                require(subcache["output_sha256"] == digest and subcache["new_cdhash"] == verified["cdhash"]
                        and subcache["pages_verified"] == verified["code_pages_verified"]
                        and subcache["page_size"] == 1 << verified["code_page_shift"], f"{name}: subcache report vs independent result")
            else:
                require(digest == old["sha256"], f"{name}: preserved file changed")
            files.append(dict(item, python_code_pages_verified=verified["code_pages_verified"], python_cdhash=verified["cdhash"],
                              python_sha256=digest, python_page_shift=verified["code_page_shift"]))
            pages += verified["code_pages_verified"]
            output_bytes += len(data)
            print(f"PYTHON VERIFIED {len(files)}/{len(rows)} {name}", flush=True)
        if manifest:
            require(pages == manifest["code_pages_verified"] and output_bytes == manifest["output_bytes"], "manifest byte/page sums")
        # This view is only a reader over original + output mappings. It does
        # not copy any untouched file or publish a complete cache directory.
        combined = dict(originals)
        combined.update(mapped)
        observed_fips = indexed(CacheGeometry(combined, all_rows, expected["images"]).fips_observations(), "path", "output FIPS object")
        require(set(observed_fips) == FIPS_IMAGES, "output view FIPS declarations changed")
        resealed = {row["path"] for row in images.values() if row["fips_hmac_resealed"]}
        require(resealed == (FIPS_IMAGES if args.mode == "complete" else FIPS_IMAGES - BLOCKED), "reported resealed FIPS inventory")
        for path in resealed:
            require(valid_fips(original_fips[path]) and valid_fips(observed_fips[path]), f"{path}: original/output consumer HMAC fails")
        for path in blocked:
            verify_excluded_fips(original_fips[path], observed_fips[path])
        for handle, before, name in generations:
            require(generation(handle) == before, f"{name}: changed during verification")
    for image in images.values():
        require(type(image["subcache_index"]) is int and 0 <= image["subcache_index"] < 78, "invalid image file index")
        require(sum(image["retained_by_feature"].values()) == sum(image["retained_by_reason"].values())
                == sum(image["retained_runtime_tiers"].values()), f"{image['path']}: retained counts")
        require(sum(image["by_rule"].values()) == image["inline_lowered"] + image["islands_lowered"], f"{image['path']}: rule counts")
    for key in ("by_rule", "retained_by_feature", "retained_runtime_tiers"):
        require(sum_maps(images.values(), key) == report[key], f"per-image {key} total")
    reasons = sum_maps(images.values(), "retained_by_reason")
    for total, image_key, file_key in (("total_pauth_edits", "pauth_edits", "pauth_edits"),
            ("total_sosetta_inline", "inline_lowered", "sosetta_inline"), ("total_sosetta_islands", "islands_lowered", "sosetta_islands"),
            ("total_fips_seals", "fips_hmac_resealed", "fips_seals_updated")):
        require(report[total] == sum(row[image_key] for row in images.values()) == sum(row[file_key] for row in subcaches.values()), f"{total} sums")
        for subcache in subcaches.values():
            require(subcache[file_key] == sum(row[image_key] for row in images.values() if row["subcache_index"] == subcache["index"]),
                    f"{subcache['filename']}: per-image {image_key} total")
    require(report["total_pool_used_bytes"] == sum(row["pool_used_bytes"] for row in subcaches.values()), "pool sum")
    require(len(resealed) == report["total_fips_seals"], "independent FIPS reseal count")
    domain = report["exclusive_domain"]
    require(domain["scope"] == "selected-images" and domain["unaudited_images_qualified"] is False, "exclusive scope")
    require(domain["islands_admitted"] == (domain["images_with_escapes"] == 0 or domain["images_with_open_store_exclusives"] == 0), "exclusive admission")
    require(domain["islands_admitted"] or report["total_sosetta_islands"] == 0, "blocked domain contains islands")
    complete = args.mode == "complete"
    result = dict(schema="sosetta-complete-cache-verification-v1" if complete else "sosetta-subset-cache-verification-v1",
        date=datetime.now(timezone.utc).date().isoformat(), tested_commit=args.tested_commit,
        scope="complete-cache offline publication" if complete else "partial offline conversion of 4652 selected images; two original FIPS blockers excluded; no complete-cache publication",
        complete_cache_verified=complete, mode=args.mode, cache_files_verified=len(files), input_files_sha256_verified=len(originals),
        images_processed=len(images), excluded_images=sorted(blocked), proven_instructions=sum(i["proven_instructions"] for i in images.values()),
        total_input_bytes=sum(f["size"] for f in history.values()), total_output_bytes=output_bytes, code_pages_verified=pages,
        python_verification_seconds=time.monotonic() - start, input_main_sha256=history[MAIN]["sha256"],
        history_manifest_sha256=hashlib.sha256(args.history.read_bytes()).hexdigest(),
        translation_report_sha256=hashlib.sha256(report_path.read_bytes()).hexdigest(),
        verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        code_page_verifier_sha256=hashlib.sha256((repo / "scripts/arm64_lowering/pipeline.py").read_bytes()).hexdigest(),
        input_bytes_rehashed_by_this_verifier=True, fips_consumer_source=FIPS_SOURCE, fips_consumer_source_sha256=FIPS_SOURCE_SHA256,
        translation={k: report[k] for k in ("elapsed_ms", "subcaches_modified", "total_pauth_edits", "total_sosetta_inline",
            "total_sosetta_islands", "total_pool_used_bytes", "total_fips_seals", "by_rule", "retained_by_feature", "retained_runtime_tiers", "exclusive_domain")},
        retained_by_reason=reasons, metrics=load_json(base / f"{args.run}.metrics.json"),
        fips_resealed=[observed_fips[path] for path in sorted(resealed)],
        original_fips_blockers=[original_fips[path] for path in sorted(blocked)], fips_declarations_observed=3,
        output_view_fips_blockers=[observed_fips[path] for path in sorted(blocked)],
        excluded_fips_owned_fields_compared=list(EXCLUDED_FIPS_OWNED_FIELDS),
        excluded_consumer_hmac_scope="observed only; the erroneous header-relative range may belong to another image",
        excluded_fips_headers_instruction_sections_and_fields_unchanged=True if blocked else None, files=files,
        os_boot_verified=False, cms_or_apple_trust_verified=False, physical_device_executed=False)
    with (base / f"{args.run}-verification.json").open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({k: v for k, v in result.items() if k != "files"}, indent=2), flush=True)


if __name__ == "__main__":
    main()
