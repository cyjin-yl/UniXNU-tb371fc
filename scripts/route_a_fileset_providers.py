"""Equal-width provider conversion with the existing Route-A CFG proof.

Declared starts are tentative roots, not unconditional instruction evidence.
All selected members participate in one proof; outgoing kernel edges are bound
later by the fileset emitter's exact-input function/data map. PACGA is rejected
because the existing EL0 SVC ABI does not establish an EL1 provider ABI.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import struct

import numpy as np
from route_a_zeta import zeta_userland_code as proof
from route_a_zeta import zeta_userland_pauth as pauth
from route_a_zeta import zeta_llvm_oracle as llvm
from route_a_fileset_image import header, member, kernel_fixups, function_starts, disjoint
from route_a_fileset_native import require


class KernelEdges:
    def __init__(self, sections):
        self.ranges = [(s["addr"], s["addr"] + s["size"]) for s in sections]
        self.reached = set()

    def __contains__(self, address):
        return address % 4 == 0 and any(a <= address < b for a, b in self.ranges)


def conversion_edits(raw, identifiers, inline_data_ranges):
    root = header(raw)
    require(root.kind == 12 and root.subtype & 0xffffff == 2, "provider input must be an arm64e fileset")
    members = {identifier: member(raw, root, identifier) for identifier in sorted(identifiers)
               if identifier in root.entries and identifier != "com.apple.kernel"}
    require(members, "no executable provider members selected")
    sections = [dict(s, owner=identifier) for identifier, item in members.items() for s in item.code]
    disjoint([(s["addr"], s["addr"] + s["size"]) for s in sections], "provider instruction spans")
    fixups = kernel_fixups(raw, root)
    starts = set().union(*(function_starts(raw, item) for item in members.values()))
    pools, decode_sections, stubs = set(), [], set()
    for section in sections:
        blob = raw[section["offset"]:section["offset"] + section["size"]]
        ranges = inline_data_ranges(blob)
        disjoint(ranges, "known inline data pools")
        cursor = 0
        for low, high in ranges + [(section["size"], section["size"])]:
            if low > cursor:
                decode_sections.append(dict(addr=section["addr"] + cursor, offset=section["offset"] + cursor,
                                            size=low - cursor))
            pools.update(range(section["addr"] + low, section["addr"] + high, 4))
            cursor = high
        if section["flags"] & 0xff == 8:
            stride = section["reserved2"]
            require(stride >= 4 and stride % 4 == 0 and section["size"] % stride == 0,
                    "invalid provider stub stride")
            stubs.update(range(section["addr"], section["addr"] + section["size"], stride))
    require(not any(value[1] and value[2] in (0, 1) and value[0] in pools for value in fixups.values()),
            "authenticated code pointer targets a known inline constant pool")
    pointers = {value[0] for value in fixups.values()}
    kernel = member(raw, root, "com.apple.kernel")
    external = KernelEdges(kernel.code)
    with llvm.session() as decoder:
        insns = proof.decode(raw, decode_sections, proof.llvm_oracle)
        result = proof.prove_roots(insns, raw, root.offset, set(), starts, starts, pointers,
                                   ordered=(("stub", stubs),), external=external, gaps=True,
                                   guard_entries=pointers | starts | stubs)
        _, code, table_words, tables, anomalies, roots = result
        require(not anomalies, "provider proof encountered an unowned control-flow path")
        decoder_identity = decoder.manifest()
    edits, rejected, unsupported = [], [], []
    counts, owners, grades = Counter(), Counter(), Counter()
    data_candidates = 0
    for section in sections:
        words = np.frombuffer(raw, dtype="<u4", count=section["size"] // 4, offset=section["offset"])
        for index in pauth.candidate_indices(words):
            address, offset = section["addr"] + int(index) * 4, section["offset"] + int(index) * 4
            word = int(words[index])
            if address in table_words or address in pools:
                require(address not in code, "candidate belongs to both code and data")
                data_candidates += 1
                continue
            if address not in code:
                rejected.append(dict(owner=section["owner"], address=hex(address), word=hex(word)))
                continue
            try:
                lowered = pauth.lower(word)
            except ValueError as error:
                unsupported.append(dict(owner=section["owner"], address=hex(address), word=hex(word), error=str(error)))
                continue
            require(lowered is not None, "candidate has no exact instruction conversion")
            mnemonic, replacement = lowered
            require(insns[address][0] == mnemonic, "CFG decoder disagrees with instruction lowering")
            edits.append(dict(owner=section["owner"], address=address, offset=offset,
                              before=word, after=replacement, mnemonic=mnemonic, grade=code[address]))
            counts[mnemonic] += 1
            owners[section["owner"]] += 1
            grades[code[address]] += 1
    report = dict(schema="route-a-fileset-provider-proof-v1", input_sha256=hashlib.sha256(raw).hexdigest(),
                  members=sorted(members), instruction_bytes=sum(s["size"] for s in sections),
                  proven_instructions=len(code), linker_starts=len(starts),
                  rewritten_instructions=len(edits), by_instruction=dict(counts), by_owner=dict(owners),
                  by_proof_grade=dict(grades), tables=len(tables), table_data_words=len(table_words),
                  known_pool_words=len(pools), preserved_data_candidates=data_candidates,
                  rejected_candidates=rejected, unsupported_instructions=unsupported, roots=roots,
                  outgoing_kernel_edges=[hex(a) for a in sorted(external.reached)],
                  decoder=decoder_identity, plain_pointer_abi=True, authentication_preserved=False,
                  pacga_policy="reject", target_isa_audited=False, runtime_verified=False)
    report["conversion_complete"] = not rejected and not unsupported
    return edits, report


def apply_edits(data, edits):
    """Offsets remain collection-absolute when XnuPrelink moves the collection."""
    seen = set()
    for edit in edits:
        offset = edit["offset"]
        require(offset not in seen and offset % 4 == 0 and 0 <= offset <= len(data) - 4,
                "duplicate or out-of-bounds provider edit")
        seen.add(offset)
        require(struct.unpack_from("<I", data, offset)[0] == edit["before"],
                "provider instruction changed between proof and final layout")
        struct.pack_into("<I", data, offset, edit["after"])
