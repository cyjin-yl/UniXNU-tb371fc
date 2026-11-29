"""Explicit PACGA compatibility ABI and its target-kernel admission.

The default policy still rejects PACGA. QARMA5-SVC-V1 is a new, whole-process
ordinary-pointer contract. It preserves generic-signature computation and
recomputation under a fresh boot key, not Apple PAC authentication or the
numeric value of signatures made under another key/algorithm.
"""
from __future__ import annotations

from collections import Counter, deque
import hashlib
import json
import os
from pathlib import Path

ABI = "qarma5-svc-v1"
POLICIES = ("reject", ABI)
SVC_MASK = 0xFFF0001F
SVC_WORD = 0xD4100001
ROOT = Path(__file__).resolve().parents[2]
HEADER = "scripts/arm64_lowering/runtime/pacga_qarma5.h"
PATCH = "patches/route-a-pacga-svc-12377.patch"
ABI_HEADER = "scripts/arm64_lowering/runtime/route_a_pacga_abi.h"
XNU_COMMIT = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def policy(value):
    require(value in POLICIES, "unsupported PACGA policy")
    return value


def is_pacga(word):
    return word & 0xFFE0FC00 == 0x9AC03000


def is_svc(word):
    return word & SVC_MASK == SVC_WORD


def encode(word):
    require(type(word) is int and 0 <= word <= 0xFFFFFFFF and is_pacga(word),
            "not a PACGA encoding")
    return SVC_WORD | ((word & 0x3FF) << 5) | (((word >> 16) & 31) << 15)


def decode(word):
    require(type(word) is int and 0 <= word <= 0xFFFFFFFF and is_svc(word),
            "not a Route A PACGA SVC encoding")
    immediate = (word >> 5) & 0x7FFF
    return 0x9AC03000 | (immediate & 0x3FF) | (((immediate >> 10) & 31) << 16)


def contract():
    return dict(abi=ABI, algorithm="QARMA-64-5/Arm-S-box",
                input_bits=[64, 64], key_bits=128, result_mask="0xffffffff00000000",
                register_31=dict(destination="discard", source="zero", modifier="sp"),
                svc_mask=hex(SVC_MASK), svc_word=hex(SVC_WORD),
                key_scope="one random kernel boot key shared by tasks and threads",
                key_source="read_random after provider POST and register_and_init_prng",
                key_startup="EARLY_BOOT/FIRST after source-provider SYSCTL/LAST",
                exception_return=dict(marker="arm_saved_state64.reserved",
                    entry_reset="every SPILL_REGISTERS", consume="once on final AArch64 EL0t return",
                    x18="restore completed saved value", arm_kernel_protect=False),
                pointer_authentication_preserved=False,
                apple_signature_values_preserved=False,
                exclusive_reservation="reject PACGA with a live reservation and any unsupported live-state escape",
                requires="all signature producers and consumers use this ABI; no imported old-key tags")


def implementation():
    sources = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
               for name in (HEADER, PATCH, ABI_HEADER)}
    value = dict(contract=contract(), xnu_commit=XNU_COMMIT, sources=sources)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return dict(value, sha256=hashlib.sha256(raw).hexdigest())


def descriptor():
    """Exact public, non-secret descriptor retained in the linked kernel."""
    return ("UNIXNU-PACGA-SVC-QARMA5-V1\n"
            "impl-sha256:" + implementation()["sha256"] + "\n"
            "key:boot/read_random\nresult:hi32/zero32\n"
            "return:handled-marker/x18/non-protect\n").encode() + b"\0"


def _generation(fd):
    s = os.fstat(fd)
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def runtime_kernel(path):
    """Bind a linked, ordinary-arm64 kernel carrying this exact runtime identity.

    The descriptor is a reproducible build contract, not an attestation by an
    untrusted producer and not evidence that this kernel has booted. The caller
    must deploy this same digest with the converted userland.
    """
    from .macho import parse_macho
    require(path is not None, "PACGA ABI requires the matching runtime kernel")
    path = Path(path)
    with path.open("rb") as stream:
        before = _generation(stream.fileno())
        raw = stream.read()
        require(_generation(stream.fileno()) == before, "PACGA runtime changed while read")
    image = parse_macho(raw)
    require(image.file_type == 2 and image.subtype_raw == 0 and not image.blockers,
            "PACGA runtime must be a supported linked ordinary-arm64 kernel")
    require(bool(image.candidate_ranges), "PACGA runtime has no executable code")
    sections = [(segment, section) for segment in image.segments for section in segment.sections
                if section.name == "__unixnu_pacga"]
    require(len(sections) == 1, "PACGA runtime descriptor is missing or duplicated")
    segment, section = sections[0]
    require(segment.name == "__DATA_CONST" and section.segment == "__DATA_CONST"
            and not section.zero_fill and not (segment.initprot & 4),
            "PACGA runtime descriptor is not non-executable file-backed constant data")
    require(raw[section.offset:section.offset + section.size] == descriptor(),
            "PACGA runtime implementation identity differs")
    return dict(schema="route-a-pacga-runtime-v1", abi=ABI,
                kernel=dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
                implementation=implementation(), runtime_boot_verified=False)


def runtime_binding(selected, kernel=None):
    policy(selected)
    if selected == "reject":
        require(kernel is None, "a PACGA kernel requires explicit PACGA ABI selection")
        return None
    return runtime_kernel(kernel)


def exclusive_analysis(insns, proven, tables):
    """Reject a new exception inside a load-exclusive/store-exclusive interval.

    The scan adds no roots and reads only already-proven instructions belonging
    to this owner. It starts after each proven load-exclusive and follows both
    conditional edges plus structurally decoded jump-table targets. A call does
    NOT clear the reservation: it records an unsupported escape and continues
    the caller fallthrough as live. Returns, unknown indirect branches, and
    edges out of the proven owner also escape. Accepting those paths requires a
    separate interprocedural reservation proof; a closed-state callee root is
    not sufficient. Existing exceptions, CLREX, and store-exclusive end a path.
    """
    from route_a_zeta import zeta_userland_code as cfg
    loads = {"ldxr", "ldxrb", "ldxrh", "ldaxr", "ldaxrb", "ldaxrh", "ldxp", "ldaxp"}
    stores = {"stxr", "stxrb", "stxrh", "stlxr", "stlxrb", "stlxrh", "stxp", "stlxp"}
    clear = stores | {"clrex", "svc", "hvc", "smc", "brk", "udf", "hlt"}
    jumps = {table["dispatch"]: table["targets"] for table in tables}
    work = deque((pc + 4, pc) for pc in proven if insns[pc][0] in loads)
    # One 1024-bit integer per reached 4-KiB code page avoids another
    # Python integer/set entry for every instruction in a very large owner.
    visited, hazards, escaped = {}, set(), set()

    def escape(pc, reason, target=None):
        escaped.add((pc, reason, target))

    while work:
        pc, source = work.pop()
        if pc not in proven:
            escape(source, "leaves proven instruction owner", pc)
            continue
        require((pc & 3) == 0, "unaligned proven instruction in PACGA reservation analysis")
        page, bit = pc >> 12, 1 << ((pc & 0xfff) >> 2)
        seen = visited.get(page, 0)
        if seen & bit:
            continue
        visited[page] = seen | bit
        mnemonic, operands = insns[pc]
        if mnemonic == "pacga":
            hazards.add(pc)
        if mnemonic in clear:
            continue
        if mnemonic in cfg.CALLS:
            target = cfg.TARGET.search(operands) if mnemonic == "bl" else None
            escape(pc, "call with live reservation",
                   int(target.group(1), 0) if target else None)
            work.append((pc + 4, pc))
            continue
        if mnemonic in cfg.STOPS:
            escape(pc, "return with live reservation")
            continue
        if mnemonic in cfg.INDIRECT:
            targets = jumps.get(pc)
            if not targets:
                escape(pc, "unknown indirect branch with live reservation")
            else:
                work.extend((target, pc) for target in targets)
            continue
        target = cfg.TARGET.search(operands)
        if mnemonic == "b":
            if target:
                work.append((int(target.group(1), 0), pc))
            else:
                escape(pc, "unresolved branch with live reservation")
            continue
        if mnemonic.startswith(("b.", "bc.")) or mnemonic in cfg.CONDITIONAL:
            if target:
                work.append((int(target.group(1), 0), pc))
            else:
                escape(pc, "unresolved conditional branch with live reservation")
        work.append((pc + 4, pc))
    escapes = [dict(va=hex(pc), reason="unsupported exclusive-state escape: " + reason,
                    **({"target": hex(target)} if target is not None else {}))
               for pc, reason, target in sorted(
                   escaped, key=lambda item: (item[0], item[1], -1 if item[2] is None else item[2]))]
    return dict(pacga=hazards, escapes=escapes)


def exclusive_edit_admission(insns, proven, tables, edits, *, selected="reject"):
    """Qualify actual edits, without demanding closure for an unchanged state.

    ``edits`` contains (VA, original word, replacement word). Each pair is
    independently checked against the production lowering's exact encoding and
    memory/branch effects. A live RET/callback is not evidence of a changed
    monitor when every edit preserves those effects. It remains a real escape
    in the report; no target is assumed, and no CLREX is inserted.

    An introduced PACGA SVC still requires the existing conservative local
    reservation check, including every unsupported escape. This result covers
    this owner's edits only: it does not qualify an unexamined callee's edits or
    prove that a separately rewritten owner cannot inherit a live monitor.
    """
    from .instructions import monitor_effect
    policy(selected)
    effects, exceptions, seen = Counter(), [], set()
    digest = hashlib.sha256()
    for pc, word, replacement in edits:
        require(type(pc) is int and pc >= 0 and not pc & 3 and pc in proven,
                "monitor edit is outside proven aligned code")
        require(pc not in seen, "duplicate monitor edit address")
        seen.add(pc)
        effect = monitor_effect(word, replacement, plain_pointers=True,
                                pacga_policy=selected)
        effects[effect] += 1
        digest.update(json.dumps([pc, word, replacement, effect],
                                 separators=(",", ":")).encode() + b"\n")
        if effect == "introduced_exception_return":
            exceptions.append(pc)
    reservation = (exclusive_analysis(insns, proven, tables) if selected == ABI
                   else dict(pacga=set(), escapes=[]))
    blocked = []
    if exceptions:
        blocked.extend(reservation["escapes"])
        blocked.extend(dict(va=hex(pc), reason="PACGA spans a live load-exclusive reservation")
                       for pc in exceptions if pc in reservation["pacga"])
    return dict(schema="route-a-exclusive-edit-admission-v1",
                scope="this-owner-instruction-delta-under-plain-pointer-ABI",
                admitted=not blocked, checked_edits=len(seen),
                checked_edit_sha256=digest.hexdigest(), effect_counts=dict(effects),
                introduced_exception_addresses=[hex(pc) for pc in exceptions],
                equivalent_monitor_effects=not exceptions,
                live_state_escapes=reservation["escapes"], blocked=blocked,
                monitor_or_event_reset_assumed=False,
                computed_target_closure_claimed=False,
                inter_owner_entry_state_proven=False)


def exclusive_domain_admission(owners, *, selected="reject"):
    """Compose owner deltas without assuming calls clear exclusive state.

    A neutral owner may export a live reservation to another owner whose PACGA
    was replaced by SVC. Local admission alone cannot qualify that combination.
    If any supplied owner introduces an exception, every unresolved live escape
    in the supplied domain is therefore a blocker. This is conservative; code
    closure roots are not an interprocedural exclusive-state proof.

    A cache, standalone image, and tree are separate supplied domains. A caller
    composing their reports must apply this gate to their combined owner set.
    This helper does not certify omitted external code or computed entry paths.
    """
    policy(selected)
    records, names, exceptions, local_blocks, escapes = [], set(), [], [], []
    for name, admission in owners:
        require(isinstance(name, str) and name and name not in names,
                "invalid or duplicate exclusive-domain owner")
        names.add(name)
        if selected == "reject" and admission is None:
            # PACGA has no permitted replacement in this policy. Final edit
            # validation still independently rejects every unsupported word.
            records.append([name, None])
            continue
        require(isinstance(admission, dict) and
                admission.get("schema") == "route-a-exclusive-edit-admission-v1",
                "missing owner exclusive-edit admission")
        counts = admission.get("effect_counts")
        introduced = admission.get("introduced_exception_addresses")
        require(isinstance(counts, dict) and
                all(isinstance(key, str) and type(value) is int and value >= 0
                    for key, value in counts.items()) and
                type(admission.get("checked_edits")) is int and
                admission.get("checked_edits") == sum(counts.values()),
                "owner exclusive-edit counts differ")
        require(isinstance(introduced, list) and
                all(isinstance(pc, str) and pc.startswith('0x') and
                    int(pc, 16) >= 0 and not int(pc, 16) & 3 for pc in introduced) and
                len(set(introduced)) == len(introduced) and
                len(introduced) == counts.get("introduced_exception_return", 0),
                "owner introduced-exception addresses differ")
        require(selected == ABI or not introduced,
                "introduced exception requires the explicit PACGA ABI")
        require(admission.get("equivalent_monitor_effects") is (not introduced),
                "owner monitor-equivalence result differs")
        blocked, live = admission.get("blocked"), admission.get("live_state_escapes")
        require(isinstance(blocked, list) and isinstance(live, list) and
                admission.get("admitted") is (not blocked),
                "owner exclusive-state result differs")
        for row in blocked + live:
            require(isinstance(row, dict) and isinstance(row.get("va"), str) and
                    isinstance(row.get("reason"), str), "malformed owner exclusive-state diagnostic")
        exceptions.extend(dict(owner=name, va=pc) for pc in introduced)
        local_blocks.extend(dict(row, owner=name) for row in blocked)
        escapes.extend(dict(row, owner=name) for row in live)
        records.append([name, admission])
    blocked = list(local_blocks)
    if exceptions:
        blocked.extend(dict(row, reason="conversion-domain introduces SVC; " + row["reason"])
                       for row in escapes)
    records.sort(key=lambda row: row[0])
    exceptions.sort(key=lambda row: (row['owner'], int(row['va'], 16)))
    escapes.sort(key=lambda row: (row['owner'], row['va'], row['reason'], row.get('target', '')))
    encoded = json.dumps(records, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return dict(schema="route-a-exclusive-domain-admission-v1",
                scope="supplied-owner-set-without-interprocedural-exclusive-assumptions",
                owner_count=len(records), owner_admissions_sha256=hashlib.sha256(encoded).hexdigest(),
                admitted=not blocked, introduced_exceptions=exceptions,
                live_state_escapes=escapes, blocked=blocked,
                equivalent_monitor_effects=not exceptions,
                code_closure_does_not_prove_exclusive_closure=True,
                computed_target_closure_claimed=False,
                omitted_external_owners_qualified=False)
