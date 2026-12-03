#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compare the 586224e real run's tail pools with stricter ownership bounds.

This is a metadata/geometry probe, not a translation or a merge-head run.
It imports the independently pinned receipt verifier only for CacheGeometry.
It does not recompute the 78 input-file content hashes or inspect output bytes.
All paths are explicit parameters; the JSON result contains no host paths.
"""

import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time


TESTED_COMMIT = "586224e9c2d23cafe33674acd6ff1c5681ece9ca"
HISTORY_SHA256 = "1304cbb861f3e43c79c650b68fc99019d27fb465497573246b3f1edaee53d827"
REPORT_SHA256 = "ac4f1058da4b6940d08cab24116db6dce42364a5ebbd50fbc8a5793e3e39e6e8"
VERIFIER_SHA256 = "df70b0871dcd57e3aac0b89d2168d2c6d3b1713cb706e93226f33cb8d655e8e7"
PRIOR_RECEIPT_SHA256 = "6d6dd2b1877da0bbe5c51a66d6998ae264cd8e1ba4f3e9c40914102f905bd6ed"
GUARD_BYTES = 16
ALIGN = 16


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def generation(handle):
    value = os.fstat(handle.fileno())
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def pinned_bytes(path, expected_sha256, label):
    with path.open("rb") as handle:
        require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode), f"{label}: not a regular file")
        before = generation(handle)
        raw = handle.read()
        require(generation(handle) == before, f"{label}: changed during read")
    require(hashlib.sha256(raw).hexdigest() == expected_sha256, f"{label}: SHA-256 differs")
    return raw


def progress(message, started):
    print(f"{message}: {time.monotonic() - started:.3f} s", file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--tested-commit", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.tested_commit) is not None
            and args.tested_commit == TESTED_COMMIT, "this probe is bound to the recorded 586224e run")
    started = time.monotonic()
    probe_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    history_raw = pinned_bytes(args.history, HISTORY_SHA256, "historical manifest")
    report_raw = pinned_bytes(args.report, REPORT_SHA256, "translation report")
    verifier_raw = pinned_bytes(args.verifier, VERIFIER_SHA256, "independent verifier")
    history = json.loads(history_raw, object_pairs_hook=unique_object)
    report = json.loads(report_raw, object_pairs_hook=unique_object)
    verifier = {"__name__": "sosetta_geometry_verifier", "__file__": str(args.verifier)}
    exec(compile(verifier_raw, "pinned-independent-verifier", "exec"), verifier)
    rows = sorted(history["files"], key=lambda row: row["index"])
    require(len(rows) == 78 and [row["index"] for row in rows] == list(range(78)), "historical file inventory")
    require(len({row["name"] for row in rows}) == 78 and len(history["images"]) == 4654, "historical inventory")
    require(report["images_processed"] == 4652 and report["os_boot_verified"] is False
            and report["complete_cache"] is False, "expected partial translation report")
    input_dir = args.input_dir or args.history.parent.parent / "input"
    progress("Pinned metadata read", started)

    with ExitStack() as stack:
        data, generations = {}, []
        for row in rows:
            name = row["name"]
            require(Path(name).name == name, "historical name is not a basename")
            handle = stack.enter_context((input_dir / name).open("rb"))
            before = generation(handle)
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode), f"{name}: not a regular file")
            require(before[2] == row["size"], f"{name}: size differs from history")
            view = stack.enter_context(mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ))
            require(view[0x58:0x68].hex() == row["uuid"], f"{name}: UUID differs from history")
            data[name] = view
            generations.append((handle, before))
        geom = verifier["CacheGeometry"](data, rows, history["images"])
        pools = []
        for row in report["subcaches"]:
            name = row["filename"]
            view = data[name]
            offset, count = struct.unpack_from("<II", view, 0x10)
            mappings = [struct.unpack_from("<QQQII", view, offset + 32 * index) for index in range(count)]
            executable = [item for item in mappings if item[4] & 4]
            require(len(executable) == 1, f"{name}: not one executable mapping")
            address, size, fileoff, maxprot, initprot = executable[0]
            require(maxprot == 5 and initprot == 5, f"{name}: mapping is not read/execute only")
            start = address + size - row["pool_bytes"]
            used_end = start + row["pool_used_bytes"]
            require(address <= start <= used_end <= address + size, f"{name}: reported pool geometry")
            pools.append(dict(filename=name, mapping_start=address, mapping_end=address + size,
                              mapping_fileoff=fileoff, old_start=start, used_end=used_end,
                              pool_bytes=row["pool_bytes"], pool_used_bytes=row["pool_used_bytes"],
                              maxprot=maxprot, initprot=initprot))
        require(len(pools) == 34 and len({p["filename"] for p in pools}) == 34, "reported pool inventory")

        # Each entry is a range record. Segments, sections and headers overlap;
        # this is intentionally not a count of distinct intervals or bytes.
        owned, image_text = [], {}
        for index, (address, path) in enumerate(geom.images):
            magic, cpu, _, _, count, command_size = struct.unpack("<6I", geom.read(address, 24))
            require(magic == 0xFEEDFACF and cpu == 0x100000C, "Mach-O header identity")
            owned.append((address, address + 32 + command_size, path, "header_and_load_commands", ""))
            commands, at = geom.read(address + 32, command_size), 0
            for _ in range(count):
                command, size = struct.unpack_from("<II", commands, at)
                require(size >= 8 and at + size <= len(commands), "load command extent")
                if command == 0x19:
                    name = commands[at + 8:at + 24].split(b"\0", 1)[0].decode()
                    low, length = struct.unpack_from("<QQ", commands, at + 24)
                    if length:
                        owned.append((low, low + length, path, "segment", name))
                    if name == "__TEXT":
                        image_text[address] = (low, length, path)
                    sections = struct.unpack_from("<I", commands, at + 64)[0]
                    require(size == 72 + 80 * sections, "section table extent")
                    for section in range(sections):
                        entry = at + 72 + 80 * section
                        section_name = commands[entry:entry + 16].split(b"\0", 1)[0].decode()
                        low, length = struct.unpack_from("<QQ", commands, entry + 32)
                        if length:
                            owned.append((low, low + length, path, "section", name + "," + section_name))
                at += size
            require(at == len(commands), "unconsumed load commands")
            if (index + 1) % 1000 == 0:
                progress(f"Image headers {index + 1}/{len(geom.images)}", started)

        metadata_records = Counter()

        def add_file_range(name, start, size, label):
            require(0 <= start <= len(data[name]) and 0 <= size <= len(data[name]) - start,
                    f"{label}: file extent")
            if not size:
                return
            metadata_records[label] += 1
            for low, high, filename, fileoff in geom.regions:
                if filename != name:
                    continue
                begin, end = max(start, fileoff), min(start + size, fileoff + high - low)
                if begin < end:
                    owned.append((low + begin - fileoff, low + end - fileoff, "<cache>", "metadata", label))

        for row in rows:
            name, view = row["name"], data[row["name"]]
            offset, count = struct.unpack_from("<II", view, 0x10)
            add_file_range(name, 0, offset, "cache_header")
            add_file_range(name, offset, 32 * count, "mapping_table")
            offset, count = struct.unpack_from("<II", view, 0x138)
            add_file_range(name, offset, 56 * count, "mapping_slide_table")
            for index in range(count):
                start, size = struct.unpack_from("<QQ", view, offset + 56 * index + 24)
                add_file_range(name, start, size, "slide_info")
        main_name = verifier["MAIN"]
        main = data[main_name]
        offset, count = struct.unpack_from("<II", main, 0x188)
        add_file_range(main_name, offset, 56 * count, "subcache_table")
        offset, count = struct.unpack_from("<II", main, 0x1C0)
        add_file_range(main_name, offset, 32 * count, "image_table")
        for index in range(count):
            start = struct.unpack_from("<I", main, offset + 32 * index + 24)[0]
            end = main.find(b"\0", start)
            require(end >= start, "unterminated image path")
            add_file_range(main_name, start, end - start + 1, "image_path")
        mapping_offset = struct.unpack_from("<I", main, 0x10)[0]
        base = struct.unpack_from("<Q", main, mapping_offset)[0]
        objc_offset, objc_size = struct.unpack_from("<QQ", main, 0x1D0)
        name, offset = geom.locate(base + objc_offset, objc_size)
        add_file_range(name, offset, objc_size, "objc_optimization_header")
        objc = geom.read(base + objc_offset, objc_size)
        require(objc_size == 136 and struct.unpack_from("<I", objc)[0] == 4, "expected ObjC v4 header")
        table_offset = struct.unpack_from("<Q", objc, 0x80)[0]
        name, offset = geom.locate(base + table_offset, 16)
        add_file_range(name, offset, 16, "objc_msgsend_table")
        count, array_offset = struct.unpack("<QQ", geom.read(base + table_offset, 16))
        name, offset = geom.locate(base + array_offset, count * 8)
        add_file_range(name, offset, count * 8, "objc_msgsend_array")
        selectors = [base + struct.unpack_from("<Q", data[name], offset + 8 * index)[0] for index in range(count)]
        require(len(selectors) == len(set(selectors)) == 34, "selector image inventory")
        for address in selectors:
            low, size, path = image_text[address]
            require(low == address, "selector __TEXT address")
            start = low + size
            name, offset = geom.locate(start, 1)
            region = next(item for item in geom.regions if item[2] == name and item[0] <= start < item[1])
            end = region[3] + region[1] - region[0]
            # Exact extent of the records already admitted by the strict 586
            # parser: only trailing all-zero records are outside the section.
            # This is geometry, not a repeat of all branch/opcode validation.
            raw = data[name][offset:end]
            nonzero = len(raw.rstrip(b"\0"))
            require(nonzero > 0 and start % 16 == 0 and nonzero % 16 == 0, "selector extent")
            require(struct.unpack_from("<I", raw, nonzero - 4)[0] == 0xD4200020, "selector final BRK")
            owned.append((start, start + nonzero, path, "selector_section", "__CACHE_OBJC,__selector_stubs"))
        progress("Known metadata and selector extents read", started)

        checked = []
        for pool in pools:
            relevant = [item for item in owned if item[0] < pool["mapping_end"] and pool["mapping_start"] < item[1]]
            protected_end = max((min(item[1], pool["mapping_end"]) for item in relevant), default=pool["mapping_start"])
            # max and align-up commute, so the recorded old start already
            # includes the exact old nonzero/DICE end plus guard and alignment.
            new_start = max(pool["old_start"], (protected_end + GUARD_BYTES + ALIGN - 1) // ALIGN * ALIGN)

            def render(item):
                return dict(image=item[2], kind=item[3], name=item[4], start=hex(item[0]), end=hex(item[1]))

            hits = [item for item in relevant if item[1] > pool["old_start"]]
            used_hits = [item for item in hits if item[0] < pool["used_end"] and pool["used_end"] > pool["old_start"]]
            checked.append(dict(filename=pool["filename"], old_start=hex(pool["old_start"]),
                                new_start=hex(new_start), protected_end=hex(protected_end),
                                pool_end=hex(pool["mapping_end"]), used_end=hex(pool["used_end"]),
                                pool_bytes=pool["pool_bytes"], pool_used_bytes=pool["pool_used_bytes"],
                                maxprot=pool["maxprot"], initprot=pool["initprot"],
                                start_unchanged=new_start == pool["old_start"],
                                pool_overlaps=[render(item) for item in hits],
                                used_overlaps=[render(item) for item in used_hits]))
        require(all(generation(handle) == before for handle, before in generations), "input FD changed during probe")
        require(sum(item["pool_used_bytes"] for item in checked) == 21584, "recorded pool-used sum")
        result = dict(
            schema="sosetta-tail-pool-ownership-geometry-v1", date=datetime.now(timezone.utc).isoformat(),
            scope="read-only geometry of the original inputs and recorded 586224e subset translation pools",
            recorded_translation_commit=args.tested_commit, probe_sha256=probe_sha256,
            history_manifest_sha256=HISTORY_SHA256, translation_report_sha256=REPORT_SHA256,
            geometry_verifier_sha256=VERIFIER_SHA256, prior_independent_receipt_sha256=PRIOR_RECEIPT_SHA256,
            full_translation_repeated=False, merge_head_executed=False, output_bytes_reverified=False,
            input_content_hashes_recomputed=False,
            input_content_hash_scope="78 file hashes were verified by the prior independently pinned receipt; this probe checks size, UUID and before/after FD generation",
            source_size_uuid_history_match=True, source_fd_generation_stable=True,
            source_files=len(rows), source_images=len(geom.images),
            protected_range_records=len(owned), protected_range_record_kinds=dict(sorted(Counter(item[3] for item in owned).items())),
            range_counts_are_overlapping_records=True, known_metadata_records=sum(metadata_records.values()),
            known_metadata_record_kinds=dict(sorted(metadata_records.items())), selector_sections=len(selectors),
            data_in_code_scope="strict 586 parser admits each DICE entry wholly within one declared instruction section, whose full range is protected here",
            guard_bytes=GUARD_BYTES, alignment_bytes=ALIGN,
            start_formula="max(recorded_old_start, align_up(protected_end + 16, 16))",
            pool_files=len(checked), pool_files_with_used_bytes=sum(item["pool_used_bytes"] > 0 for item in checked),
            pool_used_bytes=sum(item["pool_used_bytes"] for item in checked),
            changed_start_files=sum(not item["start_unchanged"] for item in checked),
            pool_overlap_files=sum(bool(item["pool_overlaps"]) for item in checked),
            used_overlap_files=sum(bool(item["used_overlaps"]) for item in checked), files=checked,
            elapsed_seconds=time.monotonic() - started,
            os_boot_verified=False, physical_device_executed=False)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
