"""Read-only diagnostics for one bounded ADR / LD1 literal-use pattern.

This module does not grant code roots, exclude data, change entry guards or
produce cache rewrite receipts. In particular, observing a 32-byte data read
does not make an ADR's other uses disappear. The normal prover and independent
consumer retain every existing code/data admission rule.
"""
import bisect
import hashlib
import re
import struct

_GPR = re.compile(r"\b(?:[xw][0-9]+|fp|lr)\b")


def address_lifetime(insns, data, translate, producer, load, base_reg, end, proven):
    """Diagnose a straight-line value lifetime, accepting only exact zero kills.

    A read/copy/store outside the one LD1 is rejected. A branch or return before
    a kill is rejected, including paths where only one successor kills the
    value. Capstone's write set alone never establishes a kill: MOVK, conditional
    writes and any other overwrite remain unproven. WZR/MOVZ W kills zero the
    full architectural X register; partial writes do not get that treatment.
    """
    from route_a_zeta import zeta_userland_code as code

    if type(base_reg) is not int or not 0 <= base_reg < 31:
        raise ValueError("literal diagnostic base must be X0 through X30")
    protected = "x%d" % base_reg
    zero_words = {0xd2800000 | base_reg, 0x52800000 | base_reg,
                  0xaa1f03e0 | base_reg, 0x2a1f03e0 | base_reg}
    checked = 0

    def result(closed, reason, pc, word=None):
        return dict(address_lifetime_closed=closed, reason=reason, at=pc,
                    word=word, base_register=protected, checked_words=checked,
                    kill=pc if closed else None)

    for pc in range(producer + 4, end, 4):
        if pc not in proven or pc not in insns:
            return result(False, "unproven-word-before-kill", pc)
        word = struct.unpack_from("<I", data, translate(pc, 4))[0]
        checked += 1
        if pc == load:
            if word & 0xfffffc00 != 0x0c402c00 or word >> 5 & 31 != base_reg:
                return result(False, "expected-no-writeback-ld1-missing", pc, word)
            continue
        if pc > load and word in zero_words:
            return result(True, "exact-full-register-zero-kill", pc, word)
        mnemonic = insns[pc][0]
        if mnemonic in ("ret", "retab", "retaa"):
            return result(False, "address-live-at-return", pc, word)
        if (mnemonic in code.CALLS + code.INDIRECT + code.CONDITIONAL
                or mnemonic == "b" or mnemonic.startswith(("b.", "bc."))):
            return result(False, "control-flow-before-kill", pc, word)
        writes = code.word_writes(word)
        if writes is None:
            return result(False, "unknown-register-effects-before-kill", pc, word)
        try:
            instruction = next(code.effect_decoder().disasm(struct.pack("<I", word), pc, count=1), None)
            if instruction is None or instruction.size != 4 or not instruction.id:
                return result(False, "unknown-read-effects-before-kill", pc, word)
            reads, _ = instruction.regs_access()
            names = [instruction.reg_name(register) for register in reads]
            if any(not name for name in names):
                return result(False, "unknown-read-effects-before-kill", pc, word)
            read_names = {code.register_alias(name) for name in names}
            mentioned = {code.register_alias(name) for name in _GPR.findall(instruction.op_str)}
        except code.CsError:
            return result(False, "unknown-read-effects-before-kill", pc, word)
        if protected in writes:
            return result(False, "overwrite-is-not-an-exact-kill", pc, word)
        if protected in read_names or protected in mentioned:
            return result(False, "additional-address-read-copy-or-store", pc, word)
    return result(False, "address-live-at-bounded-end", end)


def literal_use_observations(insns, data, translate, strong, starts, proven, guard_entries=()):
    """Observe original bytes and metadata without changing proof admission."""
    from route_a_zeta import zeta_userland_code as code

    ordered = sorted(starts)
    observations = []
    for load, (mnemonic, operands) in insns.items():
        if load not in proven or mnemonic != "ld1":
            continue
        word = struct.unpack_from("<I", data, translate(load, 4))[0]
        # Arm LD1 multiple structures, no offset: four .1d registers, no SP.
        if word & 0xfffffc00 != 0x0c402c00 or word >> 5 & 31 == 31:
            continue
        base_reg, vector = word >> 5 & 31, word & 31
        expected = "{%s}, [x%d]" % (
            ", ".join("v%d.1d" % ((vector + n) % 32) for n in range(4)), base_reg)
        if operands.replace("{ ", "{").replace(" }", "}") != expected:
            continue
        producer = None
        for distance in range(4, 17, 4):
            at = load - distance
            if at not in proven:
                break
            prior = struct.unpack_from("<I", data, translate(at, 4))[0]
            if prior & 0x9f00001f == 0x10000000 | base_reg:
                immediate = ((prior >> 5 & 0x7ffff) << 2) | (prior >> 29 & 3)
                address = at + ((immediate ^ 0x100000) - 0x100000)
                match = code.TARGET.search(insns[at][1])
                if insns[at][0] != "adr" or match is None or int(match[1], 0) != address:
                    break
                producer = at
                break
            if not code.preserves_registers(insns, data, translate, at, {"x%d" % base_reg}):
                break
        if producer is None:
            continue
        index = bisect.bisect_right(ordered, producer) - 1
        if index < 0 or index + 1 == len(ordered):
            continue
        begin, end = ordered[index:index + 2]
        if begin not in proven or not begin <= producer < load < address or address % 8:
            continue
        if address + 32 != end or not 0 < end - begin <= 65536:
            continue
        if any(pc not in insns for pc in range(begin, end, 4)):
            continue
        local = {pc: insns[pc] for pc in range(begin, end, 4)}
        walked = code.walk(local, data, translate, (begin,), set(), set(), True,
                           {begin, end}, table_context={"rejected": {}, "candidates": {}},
                           section_ends={end})
        if walked is None:
            continue
        reached, tables, anomalies = walked
        if (tables or anomalies or not {producer, load}.issubset(reached)
                or not reached.issubset(proven)
                or any(pc >= address for pc in reached)
                or any(local[pc][0] in code.CALLS + code.INDIRECT for pc in reached)):
            continue
        if not set(range(producer, load + 4, 4)).issubset(reached):
            continue
        offset = translate(begin, end - begin)
        if offset < 0 or offset + end - begin > len(data):
            continue
        entries = code.table_entry_context(insns, data, translate, guard_entries)["entries"]
        observation = dict(kind="adr-ld1-four-1d-diagnostic-v1",
            root_kind="unwind" if begin in strong else "function-start",
            atom_start=begin, atom_end=end, producer=producer, load=load,
            data_start=address, data_end=end,
            atom_sha256=hashlib.sha256(data[offset:offset + end - begin]).hexdigest(),
            strict_local_cfg_verified=True,
            data_exclusion_admitted=False,
            materialized_address_entry_present=address in entries,
            protected_entry_addresses=[pc for pc in entries if producer < pc <= load or address <= pc < end],
            address_lifetime=address_lifetime(
                insns, data, translate, producer, load, base_reg, address, reached))
        observations.append(observation)
    return sorted(observations, key=lambda row: (row["data_start"], row["load"]))
