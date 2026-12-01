"""Whole-ISA Sosetta audit and subcache island-pool planning for dyld shared caches.

This module extends Sosetta's sparse static analysis to split arm64e dyld
shared caches (``dyld_v1 arm64e``). For each audited image it runs the same
CFG proof, post-PAuth word reconstruction, allow-list classification,
exclusive-sequence check and island-pool allocation used for standalone thin
binaries, placing islands in the trailing zero slack of each subcache's
executable mapping.

Reports contain only counts, feature/rule summaries and aggregate pool metrics;
no Apple instruction bytes or payloads are emitted.
"""
from __future__ import annotations

import bisect
from collections import Counter
import concurrent.futures
import struct
from pathlib import Path

import numpy as np

from route_a_zeta import zeta_dyld_cache as dc
from route_a_zeta import zeta_userland_code as code_proof
from route_a_zeta import zeta_userland_pauth as pauth

from . import SCHEMA, classify, commpage, islands, rules, translate

VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4


def subcache_pool(cache: dc.Cache, file_index: int) -> islands.Pool | None:
    """Trailing zero slack at the end of a subcache file's executable mapping."""
    cf = cache.files[file_index]
    executable = [m for m in cf.mappings if (m[4] & VM_PROT_EXECUTE) and not (m[4] & VM_PROT_WRITE)]
    if len(executable) != 1:
        return None
    addr, size, off, _, _ = executable[0]
    sig_off, sig_size = cf.signature
    if sig_off < off + size and off < sig_off + sig_size:
        return None
    view = np.frombuffer(cf.data, dtype=np.uint8, count=size, offset=off)
    nonzero = np.flatnonzero(view)
    used_len = int(nonzero[-1]) + 1 if len(nonzero) else 0
    start_rel = (used_len + islands.GUARD + islands.ALIGN - 1) // islands.ALIGN * islands.ALIGN
    if start_rel >= size:
        return None
    pool_size = (size - start_rel) // 4 * 4
    if pool_size <= 0:
        return None
    return islands.Pool(cf.path.name, addr + start_rel, off + start_rel, pool_size)


def _va_to_off(cache: dc.Cache, file_index: int):
    def resolve(address: int, length: int) -> int:
        idx, off, room = cache.locate(address)
        if idx != file_index or room < length:
            raise ValueError(f"{address:#x} is not in subcache file {file_index}")
        return off
    return resolve


def audit_image(cache: dc.Cache, target, image_path: str, *, pacga_policy: str = "reject",
                share_helpers: bool = True, slide_targets=None,
                allocator: islands.Allocator | None = None) -> dict:
    """CFG-prove, classify and plan Sosetta lowerings for one cached image."""
    matches = [addr for addr, path in cache.images if path == image_path]
    if not matches:
        raise ValueError(f"image not found in shared cache: {image_path}")
    address = matches[0]
    image = dc.Image(cache, address, image_path)
    sections = image.instruction_sections()
    if not sections:
        return dict(
            path=image_path, subcache=None, proven_instructions=0, equal_width_edits=0,
            census={}, native_requires={}, lowerable={}, retained=[],
            island_pool_used_bytes=0, island_pool_unshared_bytes=0,
            shared_helpers=0, native_on_target=True,
        )
    file_index = sections[0]["file"]
    data = cache.files[file_index].data
    strong, weak, starts = image.roots()
    ordered = [("landing", image.landing_pads()), ("stub", image.stub_entries())]
    insns = code_proof.decode(data, sections, code_proof.llvm_oracle)
    pointers = set()
    if slide_targets is not None and len(slide_targets):
        for sec in sections:
            lo, hi = np.searchsorted(slide_targets, [sec["addr"], sec["addr"] + sec["size"]])
            pointers.update(int(t) for t in slide_targets[lo:hi] if not int(t) & 3)
    coverage = dc.Coverage([(s["addr"], s["addr"] + s["size"]) for s in sections])
    coverage.reached = set()
    _, proven, _, tables, _, _ = code_proof.prove_roots(
        insns, data, _va_to_off(cache, file_index), strong, weak, starts,
        pointers, ordered, coverage, gaps=True,
        section_ends={s["addr"] + s["size"] for s in sections},
    )

    sites, section_words, equal_width = [], 0, 0
    for sec in sections:
        base_va, base_off = sec["addr"], sec["offset"]
        for va in range(base_va, base_va + sec["size"], 4):
            section_words += 1
            if va not in proven:
                continue
            off = base_off + (va - base_va)
            word = struct.unpack_from("<I", data, off)[0]
            blocker = None
            try:
                lowered = pauth.lower(word, pacga_policy=pacga_policy)
            except ValueError as err:
                lowered, blocker = None, getattr(err, "reason", None) or str(err)
            if lowered:
                word, equal_width = lowered[1], equal_width + 1
            sites.append((va, off, word, blocker))

    verdicts = classify.classify_words({w for _, _, w, _ in sites}, target)
    word_counts = Counter(w for _, _, w, _ in sites) if share_helpers else None
    if allocator is None:
        allocator = islands.Allocator(subcache_pool(cache, file_index))
    used_before = allocator.used
    helpers_before = len(allocator.helpers)

    census, requires = Counter(), Counter()
    lowered_by_rule, strategies = Counter(), Counter()
    retained_groups: dict[str, dict] = {}
    emitted = set()
    unshared_bytes = 0
    live = None
    max_branch_distance = 0
    unique_lowered_words: dict[str, set[int]] = {}

    for va, off, word, blocker in sites:
        verdict = verdicts[word]
        census[verdict.status] += 1
        if verdict.status == "native":
            if verdict.requires:
                requires[verdict.requires] += 1
            continue
        feature = verdict.feature or verdict.status.upper()
        try:
            lowering = rules.lower(word, target) if verdict.status == "foreign" else None
            reason = blocker or ("no_lowering_rule" if verdict.status == "foreign" else verdict.status)
        except rules.Reject as rejected:
            lowering, reason = None, rejected.reason

        used_shared = False
        placed = None
        if lowering is not None and lowering.kind == "island":
            if live is None:
                live = islands.live_exclusive(insns, proven, tables)
            if va in live:
                lowering, reason = None, "inside_exclusive_sequence"
            else:
                unshared_bytes += 4 * (len(lowering.words) + 1)
                helper = (rules.shared_helper_body(word, lowering)
                          if share_helpers and word_counts[word] >= 2 else None)
                try:
                    if helper is not None:
                        placed = allocator.place_shared(va, word, helper, rules.FRAME)
                        used_shared = True
                    else:
                        placed = allocator.place(va, lowering.words)
                except islands.IslandError as err:
                    lowering, reason = None, str(err)

        if lowering is None:
            group = retained_groups.setdefault(feature, dict(
                feature=feature, sites=0, instructions=Counter(), reasons=Counter(),
            ))
            group["sites"] += 1
            group["instructions"][verdict.name] += 1
            group["reasons"][reason] += 1
            continue

        lowered_by_rule[lowering.rule] += 1
        strat = f"{lowering.strategy}:shared_helper" if used_shared else lowering.strategy
        strategies[f"{lowering.rule}:{lowering.kind}:{strat}"] += 1
        unique_lowered_words.setdefault(lowering.feature, set()).add(word)
        if lowering.kind == "inline":
            emitted.add(lowering.words[0])
        else:
            emitted.add(placed["site_word"])
            emitted.update(placed["words"])
            max_branch_distance = max(max_branch_distance, abs(placed["island_va"] - va))

    for helper in allocator.helpers.values():
        emitted.update(helper["words"])
    if emitted:
        bad = {w: v.name for w, v in classify.classify_words(emitted, target).items() if v.status != "native"}
        if bad:
            raise translate.TranslationError(
                "cache lowering emitted non-native word(s): "
                + ", ".join(f"{w:#010x} {n}" for w, n in sorted(bad.items())[:4])
            )

    retained = [
        dict(
            feature=g["feature"], sites=g["sites"],
            instructions=dict(sorted(g["instructions"].items())),
            reasons=dict(sorted(g["reasons"].items())),
            instructions_unchanged=True, executes_on_target=False,
        )
        for _, g in sorted(retained_groups.items())
    ]
    pool = allocator.pool
    return dict(
        path=image_path,
        subcache=cache.files[file_index].path.name,
        subcache_pool_bytes=0 if pool is None else pool.size,
        proven_instructions=len(proven),
        unproven_words=section_words - len(proven),
        equal_width_edits=equal_width,
        census=dict(sorted(census.items())),
        native_requires=dict(sorted(requires.items())),
        lowered=dict(
            by_rule=dict(sorted(lowered_by_rule.items())),
            strategies=dict(sorted(strategies.items())),
            unique_words_by_feature={k: len(v) for k, v in sorted(unique_lowered_words.items())},
        ),
        retained=retained,
        island_pool_used_bytes=allocator.used - used_before,
        island_pool_unshared_bytes=unshared_bytes,
        shared_helpers_added=len(allocator.helpers) - helpers_before,
        max_branch_distance_bytes=max_branch_distance,
        native_on_target=not retained,
    )


def _audit_subcache_group(args):
    cache_path, target_name, file_index, image_paths, pacga_policy, share_helpers, slide_targets = args
    from . import target as targets
    target = targets.load(target_name)
    cache = dc.Cache(cache_path)
    try:
        pool = subcache_pool(cache, file_index)
        alloc = islands.Allocator(pool)
        records = [
            audit_image(
                cache, target, path, pacga_policy=pacga_policy,
                share_helpers=share_helpers, slide_targets=slide_targets, allocator=alloc,
            )
            for path in image_paths
        ]
        sc_name = cache.files[file_index].path.name
        sc_summary = dict(
            pool_bytes=0 if pool is None else pool.size,
            used_bytes=alloc.used,
            remaining_bytes=0 if pool is None else pool.size - alloc.used,
            shared_helpers=len(alloc.helpers),
            islands=len(alloc.islands),
        )
        return sc_name, sc_summary, records
    finally:
        for cf in cache.files:
            cf.close()


def audit_cache(cache_path: Path, target, *, image_paths: list[str] | None = None,
                pacga_policy: str = "reject", share_helpers: bool = True,
                jobs: int = 1) -> dict:
    """Audit selected (or all) images of a split dyld shared cache with per-subcache pools."""
    cache = dc.Cache(cache_path)
    try:
        selected = image_paths if image_paths is not None else [path for _, path in cache.images]
        slide_targets = cache.slide_targets()
        subcache_inventory = {}
        for fi, cf in enumerate(cache.files):
            pool = subcache_pool(cache, fi)
            subcache_inventory[cf.path.name] = dict(
                pool_bytes=0 if pool is None else pool.size,
                pool_va=None if pool is None else hex(pool.vmaddr),
            )
        by_path = {path: addr for addr, path in cache.images}
        groups: dict[int, list[str]] = {}
        empty_records: dict[str, dict] = {}
        for path in selected:
            if path not in by_path:
                raise ValueError(f"image not found in shared cache: {path}")
            img = dc.Image(cache, by_path[path], path)
            secs = img.instruction_sections()
            if not secs:
                empty_records[path] = audit_image(
                    cache, target, path, pacga_policy=pacga_policy,
                    share_helpers=share_helpers, slide_targets=slide_targets,
                )
            else:
                groups.setdefault(secs[0]["file"], []).append(path)
        cache_files_count = len(cache.files)
        cache_total_images = len(cache.images)
        touched_subcaches = {}
        by_record_path = dict(empty_records)
        if jobs <= 1 or len(groups) <= 1:
            for fi, paths in groups.items():
                pool = subcache_pool(cache, fi)
                alloc = islands.Allocator(pool)
                for path in paths:
                    by_record_path[path] = audit_image(
                        cache, target, path, pacga_policy=pacga_policy,
                        share_helpers=share_helpers, slide_targets=slide_targets, allocator=alloc,
                    )
                touched_subcaches[cache.files[fi].path.name] = dict(
                    pool_bytes=0 if pool is None else pool.size,
                    used_bytes=alloc.used,
                    remaining_bytes=0 if pool is None else pool.size - alloc.used,
                    shared_helpers=len(alloc.helpers),
                    islands=len(alloc.islands),
                )
        else:
            work = [
                (cache_path, target.name, fi, paths, pacga_policy, share_helpers, slide_targets)
                for fi, paths in sorted(groups.items())
            ]
            with concurrent.futures.ProcessPoolExecutor(max_workers=min(jobs, len(work))) as executor:
                for sc_name, sc_summary, group_records in executor.map(_audit_subcache_group, work):
                    touched_subcaches[sc_name] = sc_summary
                    for rec in group_records:
                        by_record_path[rec["path"]] = rec
        records = [by_record_path[path] for path in selected]
        return dict(
            schema="sosetta-cache-audit-v1",
            sosetta_schema=SCHEMA,
            target=target.summary(),
            decoder=translate._decoder_identity(),
            pacga_policy=pacga_policy,
            share_helpers=share_helpers,
            cache_files=cache_files_count,
            cache_total_images=cache_total_images,
            audited_images=len(records),
            total_subcache_pool_bytes=sum(v["pool_bytes"] for v in subcache_inventory.values()),
            subcaches=dict(sorted(touched_subcaches.items())),
            images=records,
            image_written=False,
            os_boot_verified=False,
        )
    finally:
        for cf in cache.files:
            cf.close()
