"""Translate one thin arm64e userland Mach-O for a target CPU.

Stage 1 is the existing, unchanged equal-width PAuth lowering with all of its
Mach-O, CFG, proof and signature gates. Sosetta is stage 2: it classifies every
instruction the CFG proof reached, lowers the foreign ones it has a rule for,
and records the rest. Its output differs from the stage 1 output only in bytes
it can account for, and it is checked against that output byte by byte.
"""
from __future__ import annotations

import bisect
from collections import Counter
import hashlib
import struct

from arm64_lowering import pipeline
from arm64_lowering.macho import MachOError, parse_macho
from route_a_zeta import zeta_llvm_oracle as llvm
from route_a_zeta import zeta_userland_code as code_proof
from route_a_zeta import zeta_userland_pauth as pauth

from . import SCHEMA, classify, commpage, islands, rules

RETAINED_POLICIES = ("report", "reject")
SITE_LIMIT = 4096       # per-feature site records kept in a report


class TranslationError(MachOError):
    pass


def _require(condition, message):
    if not condition:
        raise TranslationError(message)


def _decoder_identity():
    manifest = llvm.decoder_manifest()
    return dict(invocation=manifest["invocation"], sha256=manifest["binary"]["sha256"],
                version=manifest["version"].splitlines()[0])


def _proven_sites(stage1, info, sections, code, pacga_policy):
    """(address, file offset, word after the equal-width stage, blocker) per audited instruction.

    The word is computed with the same per-instruction policy the equal-width
    stage applies. When that stage's real output is supplied the two must
    agree, so an audit without output and a translation see identical code.
    """
    excluded = set()
    for offset, length, _ in info["dice"]:
        excluded.update(range(offset & ~3, (offset + length + 3) & ~3, 4))
    sites, words, edits = [], 0, 0
    for section in sections:
        for address in range(section["addr"], section["addr"] + section["size"], 4):
            words += 1
            offset = section["offset"] + address - section["addr"]
            if address not in code or offset in excluded:
                continue
            word, blocker = struct.unpack_from("<I", info["data"], offset)[0], None
            try:
                lowered = pauth.lower(word, pacga_policy=pacga_policy)
            except ValueError as error:
                lowered, blocker = None, getattr(error, "reason", None) or str(error)
            if lowered:
                word, edits = lowered[1], edits + 1
            if stage1 is not None:
                _require(blocker is None and struct.unpack_from("<I", stage1, offset)[0] == word,
                         f"equal-width stage output differs from its policy at {address:#x}")
            sites.append((address, offset, word, blocker))
    return sites, words, edits


def _function_context(data, info, insns, code, addresses):
    """Function start, direct callers and capability tests for retained sites."""
    _, _, starts = code_proof.seeds(data, info)
    starts = sorted(starts)
    wanted = {}
    for address in addresses:
        index = bisect.bisect_right(starts, address) - 1
        if index >= 0:
            end = starts[index + 1] if index + 1 < len(starts) else max(insns) + 4
            wanted[address] = (starts[index], end)
    functions = set(wanted.values())
    callers = Counter()
    entries = {start for start, _ in functions}
    for pc in code:
        mnemonic, operands = insns[pc]
        if mnemonic in ("b", "bl"):
            target = code_proof.TARGET.search(operands)
            if target and int(target.group(1), 0) in entries:
                callers[int(target.group(1), 0)] += 1
    details = {}
    for start, end in functions:
        bits = commpage.capability_tests(insns, code, start, end)
        details[start] = dict(function=hex(start), direct_branches_to_entry=callers[start],
                              capability_bits_tested=[dict(bit=bit, name=commpage.BITS.get(bit))
                                                      for bit in bits])
    return {address: start for address, (start, _) in wanted.items()}, details


def plan(data: bytes, target, *, stage1: bytes | None = None, expected_proven: int | None = None,
         pacga_policy: str = "reject", share_helpers: bool = False) -> dict:
    """Classify proven code as it is after the equal-width stage and decide every site.

    Without ``stage1`` this is an audit: nothing is written and no signature is
    needed, so it also covers images the equal-width signer cannot yet handle.
    """
    image = parse_macho(data)
    _require(not image.blockers, "blocked input: " + "; ".join(image.blockers))
    _require(image.is_arm64e, "Sosetta expects a thin arm64e userland image")
    rewriter = pipeline.load_rewriter()
    info = image.to_zeta_info()
    sections = rewriter.instruction_sections(info)
    if not sections:
        empty = dict(proven_instructions=0, audited_instructions=0, unproven_words=0,
                     equal_width_edits=0)
        return dict(image=image, proof=empty, census={}, native_requires={}, inline=[], islands=[],
                    helpers=[], retained=[], functions={}, pool=None, used=0,
                    exclusive_state=dict(live=set(), escapes=[]))
    insns, code, _, tables, _, _ = code_proof.prove(
        data, info, sections, rewriter.va_to_off(info), code_proof.llvm_oracle, gaps=True)
    _require(expected_proven is None or expected_proven == len(code),
             "Sosetta and the equal-width stage proved different code")
    sites, section_words, equal_width = _proven_sites(
        stage1, dict(info, data=data), sections, code, pacga_policy)
    verdicts = classify.classify_words({word for _, _, word, _ in sites}, target)
    word_counts = Counter(word for _, _, word, _ in sites) if share_helpers else None
    census, requires = Counter(), Counter()
    inline, placed, retained = [], [], []
    allocator = islands.Allocator(islands.find_pool(image, data))
    # Record live escapes even when this image needs no islands: another image
    # in a conversion domain may contain a callee that would otherwise move.
    exclusive = islands.exclusive_analysis(insns, code, tables)
    for address, offset, word, blocker in sites:
        verdict = verdicts[word]
        census[verdict.status] += 1
        if verdict.status == "native":
            if verdict.requires:
                requires[verdict.requires] += 1
            continue
        record = dict(va=address, fileoff=offset, word=word, name=verdict.name,
                      feature=verdict.feature or verdict.status.upper())
        try:
            lowering = rules.lower(word, target) if verdict.status == "foreign" else None
            reason = blocker or ("no_lowering_rule" if verdict.status == "foreign" else verdict.status)
        except rules.Reject as rejected:
            lowering, reason = None, rejected.reason
        used_shared = False
        if lowering is not None and lowering.kind == "island":
            if address in exclusive["live"]:
                lowering, reason = None, "inside_exclusive_sequence"
            elif exclusive["escapes"]:
                lowering, reason = None, "unresolved_exclusive_state_escape"
            else:
                helper = (rules.shared_helper_body(word, lowering)
                          if share_helpers and word_counts[word] >= 2 else None)
                try:
                    if helper is not None:
                        record.update(allocator.place_shared(address, word, helper, rules.FRAME))
                        used_shared = True
                    else:
                        record.update(allocator.place(address, lowering.words))
                except islands.IslandError as error:
                    lowering, reason = None, str(error)
        if lowering is None:
            retained.append(dict(record, reason=reason))
            continue
        record.update(rule=lowering.rule,
                      strategy=f"{lowering.strategy}:shared_helper" if used_shared else lowering.strategy,
                      stack_bytes=rules.FRAME if used_shared else lowering.stack_bytes)
        if lowering.kind == "inline":
            inline.append(dict(record, replacement=lowering.words[0]))
        else:
            placed.append(record)
    helpers = list(allocator.helpers.values())
    emitted = {edit["replacement"] for edit in inline} | {edit["site_word"] for edit in placed}
    for edit in placed:
        emitted.update(edit["words"])
    for helper in helpers:
        emitted.update(helper["words"])
    emitted_verdicts = classify.classify_words(emitted, target)
    foreign = {word: verdict.name for word, verdict in emitted_verdicts.items()
               if verdict.status != "native"}
    _require(not foreign, "a lowering emitted an instruction the target lacks: " +
             ", ".join(f"{word:#010x} {name}" for word, name in sorted(foreign.items())[:4]))
    for edit in inline:
        req = emitted_verdicts[edit["replacement"]].requires
        if req:
            requires[req] += 1
    for edit in placed:
        for word in edit["words"]:
            req = emitted_verdicts[word].requires
            if req:
                requires[req] += 1
    for helper in helpers:
        for word in helper["words"]:
            req = emitted_verdicts[word].requires
            if req:
                requires[req] += 1
    owners, functions = _function_context(data, info, insns, code, [site["va"] for site in retained])
    for site in retained:
        site["function"] = owners.get(site["va"])
    return dict(image=image, census=dict(census), native_requires=dict(requires), inline=inline,
                islands=placed, helpers=helpers, retained=retained, functions=functions,
                pool=allocator.pool, used=allocator.used, exclusive_state=exclusive,
                proof=dict(proven_instructions=len(code), audited_instructions=len(sites),
                           unproven_words=section_words - len(code), equal_width_edits=equal_width))


def apply(stage1: bytes, decided: dict) -> tuple[bytes, dict | None]:
    """Write planned edits and islands, re-hash code pages, and account for every byte."""
    if not decided["inline"] and not decided["islands"]:
        return stage1, None
    image, rewriter = decided["image"], pipeline.load_rewriter()
    out, owned = bytearray(stage1), set()

    def put(offset, word, expected):
        _require(struct.unpack_from("<I", out, offset)[0] == expected, "stale Sosetta edit")
        struct.pack_into("<I", out, offset, word)
        owned.update(range(offset, offset + 4))

    for edit in decided["inline"]:
        _require(image.is_candidate(edit["fileoff"]), "edit outside validated code candidates")
        put(edit["fileoff"], edit["replacement"], edit["word"])
    for helper in decided.get("helpers", ()):
        for index, word in enumerate(helper["words"]):
            put(helper["helper_fileoff"] + 4 * index, word, 0)
    for edit in decided["islands"]:
        _require(image.is_candidate(edit["fileoff"]), "edit outside validated code candidates")
        put(edit["fileoff"], edit["site_word"], edit["word"])
        for index, word in enumerate(edit["words"]):
            put(edit["island_fileoff"] + 4 * index, word, 0)
    result = parse_macho(bytes(out))
    _require(not result.blockers, "translated image has unexpected geometry")
    directory = pipeline.validated_code_directory(
        out, result.code_signature, require_ad_hoc=True, page_shifts=(12, 14))
    _require(all(offset < directory["code_limit"] for offset in owned), "edit inside the signature")
    pipeline.resign_code_pages(out, directory)
    first = directory["at"] + directory["hash_offset"]
    owned.update(range(first, first + 32 * directory["code_slots"]))
    changed = [index for index in range(len(out)) if out[index] != stage1[index]]
    _require(len(out) == len(stage1) and set(changed) <= owned, "Sosetta changed bytes it does not own")
    verified = pipeline.verify_code_pages(bytes(out), result.code_signature)
    _require(verified["cdhash"] == rewriter.cdhash(out, directory).hex(),
             "independent CodeDirectory hash differs")
    return bytes(out), verified


def _retained_report(decided):
    groups = {}
    for site in decided["retained"]:
        group = groups.setdefault(site["feature"], dict(
            feature=site["feature"], sites=0, instructions=Counter(), reasons=Counter(),
            functions=set(), records=[]))
        group["sites"] += 1
        group["instructions"][site["name"]] += 1
        group["reasons"][site["reason"]] += 1
        if site["function"] is not None:
            group["functions"].add(site["function"])
        if len(group["records"]) < SITE_LIMIT:
            group["records"].append(dict(va=hex(site["va"]), fileoff=site["fileoff"],
                                         word=f'{site["word"]:#010x}', name=site["name"],
                                         reason=site["reason"],
                                         function=None if site["function"] is None else hex(site["function"])))
    report = []
    for feature in sorted(groups):
        group = groups[feature]
        report.append(dict(
            feature=feature, sites=group["sites"],
            instructions=dict(sorted(group["instructions"].items())),
            reasons=dict(sorted(group["reasons"].items())),
            functions=[decided["functions"][start] for start in sorted(group["functions"])],
            records=group["records"], records_truncated=group["sites"] > len(group["records"]),
            instructions_unchanged=True, executes_on_target=False,
            runtime_dispatch_verified=False))
    return report


def _edit_report(edits, *, island):
    report = []
    for edit in edits:
        entry = dict(va=hex(edit["va"]), fileoff=edit["fileoff"], original=f'{edit["word"]:#010x}',
                     name=edit["name"], feature=edit["feature"], rule=edit["rule"],
                     strategy=edit["strategy"])
        if island:
            entry.update(island_va=hex(edit["island_va"]), island_fileoff=edit["island_fileoff"],
                         site_word=f'{edit["site_word"]:#010x}', stack_bytes=edit["stack_bytes"],
                         words=[f"{word:#010x}" for word in edit["words"]])
            if "helper_va" in edit:
                entry["helper_va"] = hex(edit["helper_va"])
        else:
            entry["replacement"] = f'{edit["replacement"]:#010x}'
        report.append(entry)
    return report


def _helper_report(helpers):
    return [dict(word=f'{h["word"]:#010x}', helper_va=hex(h["helper_va"]),
                 helper_fileoff=h["helper_fileoff"],
                 words=[f"{word:#010x}" for word in h["words"]])
            for h in helpers]


def describe(decided: dict, target) -> dict:
    """The Sosetta section of a report; contains no instruction bytes of the input image
    beyond individual retained or lowered words."""
    pool = decided["pool"]
    retained = _retained_report(decided)
    helpers = decided.get("helpers", ())
    lowered = dict(inline=_edit_report(decided["inline"], island=False),
                   islands=_edit_report(decided["islands"], island=True),
                   by_rule=dict(sorted(Counter(edit["rule"] for edit in
                                               decided["inline"] + decided["islands"]).items())))
    if helpers:
        lowered["shared_helpers"] = _helper_report(helpers)
    return dict(
        schema=SCHEMA, target=target.summary(), decoder=_decoder_identity(),
        proof=decided["proof"], census=dict(sorted(decided["census"].items())),
        native_requires=dict(sorted(decided["native_requires"].items())),
        lowered=lowered,
        exclusive_state=dict(
            scope="local-load-exclusive-origins-in-supplied-proven-code",
            live_instruction_count=len(decided["exclusive_state"]["live"]),
            escapes=decided["exclusive_state"]["escapes"],
            unresolved_escape_blocks_islands=bool(decided["exclusive_state"]["escapes"]),
            external_entry_state_proven=False),
        retained=retained,
        island_pool=None if pool is None else dict(
            segment=pool.segment, va=hex(pool.vmaddr), fileoff=pool.fileoff, bytes=pool.size,
            used_bytes=decided["used"]),
        capability_source=commpage.SOURCE,
        every_proven_instruction_classified=True,
        unproven_words_not_audited=decided["proof"]["unproven_words"],
        native_on_target=not retained,
        physical_execution_verified=False)


def audit_userland(data: bytes, *, target, pacga_policy: str = "reject",
                   share_helpers: bool = False) -> dict:
    """Classify an image as translation would leave it, without writing anything."""
    decided = plan(data, target, pacga_policy=pacga_policy, share_helpers=share_helpers)
    section = describe(decided, target)
    return dict(schema="sosetta-audit-v1", input_sha256=hashlib.sha256(data).hexdigest(),
                input_bytes=len(data), pacga_policy=pacga_policy, sosetta=section,
                image_written=False, os_boot_verified=False)


def translate_userland(data: bytes, *, target, plain_pointers: bool = False,
                       retained: str = "report", share_helpers: bool = False,
                       strip_cms_to_adhoc: bool = False, **stage1_options) -> tuple[bytes, dict]:
    """Equal-width PAuth lowering followed by Sosetta; returns (image, report).

    ``retained="reject"`` refuses an image that keeps any instruction the
    target cannot execute. The default reports them and leaves them unchanged.
    ``strip_cms_to_adhoc=True`` explicitly stages a CMS-signed Mach-O (common
    on macOS system and app binaries) as an equal-length ad-hoc image before
    rewriting.
    """
    _require(retained in RETAINED_POLICIES, "unsupported retained-instruction policy")
    original_sha256 = hashlib.sha256(data).hexdigest()
    cms_staging = None
    working = data
    if strip_cms_to_adhoc:
        working, cms_staging = pipeline.stage_adhoc_signature(data)
    stage1, report = pipeline.rewrite_userland(working, plain_pointers=plain_pointers, **stage1_options)
    decided = plan(working, target, stage1=stage1,
                   expected_proven=report["code_proof"]["proven_instructions"],
                   pacga_policy=stage1_options.get("pacga_policy", "reject"),
                   share_helpers=share_helpers)
    _require(decided["proof"]["equal_width_edits"] == report["instruction_edits"],
             "Sosetta and the equal-width stage count different edits")
    section = describe(decided, target)
    if retained == "reject" and section["retained"]:
        summary = ", ".join(f'{group["feature"]}:{group["sites"]}' for group in section["retained"])
        raise TranslationError("image retains instructions the target lacks: " + summary)
    output, verified = apply(stage1, decided)
    report["equal_width_stage"] = dict(output_sha256=report["output_sha256"], cdhash=report["cdhash"])
    if cms_staging is not None:
        report["original_input_sha256"] = original_sha256
        report["cms_staging"] = cms_staging
    if verified is not None:
        report.update(cdhash=verified["cdhash"], independent_signature=verified,
                      output_sha256=hashlib.sha256(output).hexdigest())
    requirements = [item for item in report["runtime_requirements"]
                    if not item.startswith("non-PAuth instructions")]
    if section["retained"]:
        requirements.append("retained instructions listed under sosetta.retained are never executed "
                            "on the target, or a matching runtime supplies their semantics")
    if section["native_requires"]:
        requirements.append("the target kernel enables the EL0 controls listed under sosetta.native_requires")
    report.update(target_isa_audited=True, sosetta=section, runtime_requirements=requirements)
    return output, report
