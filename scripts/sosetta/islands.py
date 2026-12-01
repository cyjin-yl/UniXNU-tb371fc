"""Out-of-line placement for lowerings longer than one instruction.

An island lives in the zero-filled slack that already ends an executable
segment: the bytes between the last section and the segment's file end. Using
it changes no load command, address, segment size or file length, so every
existing geometry check still applies; only code-page hashes change, as they
already do for equal-width edits.

The site becomes ``B island`` and the island ends with ``B site+4``. Both are
direct branches, so no register, flag or stack slot carries the transfer.
"""
from __future__ import annotations

from dataclasses import dataclass

from route_a_zeta import zeta_userland_code as cfg

from . import encode

GUARD = 16      # zero bytes kept after the last section
ALIGN = 16

LOAD_EXCLUSIVE = frozenset({"ldxr", "ldxrb", "ldxrh", "ldaxr", "ldaxrb", "ldaxrh", "ldxp", "ldaxp"})
END_EXCLUSIVE = frozenset({"stxr", "stxrb", "stxrh", "stlxr", "stlxrb", "stlxrh", "stxp", "stlxp",
                           "clrex", "svc", "hvc", "smc", "brk", "udf", "hlt"})


class IslandError(ValueError):
    pass


@dataclass(frozen=True)
class Pool:
    segment: str
    vmaddr: int
    fileoff: int
    size: int

    @property
    def end(self) -> int:
        return self.vmaddr + self.size


def find_pool(image, data) -> Pool | None:
    """The zero slack ending the executable segment that holds the code.

    Returns None when the image has no usable slack. The range must be file
    backed, lie after every section of its segment, and be zero in the input.
    """
    executable = [segment for segment in image.segments
                  if segment.initprot & 4 and segment.filesize and
                  any(section.flags & 0x80000400 and section.size for section in segment.sections)]
    if len(executable) != 1:
        return None
    segment = executable[0]
    if segment.initprot & 2 or segment.flags:
        return None
    used = max(section.addr + section.size for section in segment.sections)
    file_end = segment.vmaddr + segment.filesize
    start = (used + GUARD + ALIGN - 1) // ALIGN * ALIGN
    if start >= file_end:
        return None
    tail = segment.fileoff + (used - segment.vmaddr)
    if any(data[tail:segment.fileoff + segment.filesize]):
        return None
    for name in ("code_signature", "chained_fixups"):
        region = getattr(image, name)
        if region and region["offset"] < segment.fileoff + segment.filesize and \
                segment.fileoff < region["offset"] + region["size"]:
            return None
    size = (file_end - start) // 4 * 4
    return Pool(segment.name, start, segment.fileoff + (start - segment.vmaddr), size)


class Allocator:
    """Sequential island placement inside one pool, with optional shared helpers."""

    def __init__(self, pool: Pool | None):
        self.pool, self.used, self.islands = pool, 0, []
        self.helpers: dict[int, dict] = {}

    def place(self, site_va: int, body: tuple[int, ...]) -> dict:
        """Reserve an island for ``site_va``; returns its record or raises."""
        if self.pool is None:
            raise IslandError("no_island_pool")
        size = 4 * (len(body) + 1)
        if self.used + size > self.pool.size:
            raise IslandError("island_pool_exhausted")
        address = self.pool.vmaddr + self.used
        try:
            enter = encode.branch(site_va, address)
            leave = encode.branch(address + 4 * len(body), site_va + 4)
        except encode.EncodeError as error:
            raise IslandError("island_out_of_branch_range") from error
        record = dict(island_va=address, island_fileoff=self.pool.fileoff + self.used,
                      site_word=enter, words=tuple(body) + (leave,))
        self.used += size
        self.islands.append(record)
        return record

    def place_shared(self, site_va: int, key: int, helper_body: tuple[int, ...],
                     frame: int = 160) -> dict:
        """Reserve a 4-word trampoline calling one shared helper for ``key``.

        The trampoline executes ``str x30, [sp, #-frame]! ; bl helper ;
        ldr x30, [sp], #frame ; b site+4``, keeping the 128-byte red zone clear
        and reducing per-site pool cost from 140 bytes (FJCVTZS) to 16 bytes.
        """
        if self.pool is None:
            raise IslandError("no_island_pool")
        new_helper = key not in self.helpers
        helper_size = 4 * (len(helper_body) + 1) if new_helper else 0
        tramp_size = 16
        if self.used + helper_size + tramp_size > self.pool.size:
            raise IslandError("island_pool_exhausted")
        if new_helper:
            helper_va = self.pool.vmaddr + self.used
            helper_off = self.pool.fileoff + self.used
            helper_words = tuple(helper_body) + (encode.RET,)
            tramp_va = helper_va + helper_size
            tramp_off = helper_off + helper_size
        else:
            helper_va = self.helpers[key]["helper_va"]
            tramp_va = self.pool.vmaddr + self.used
            tramp_off = self.pool.fileoff + self.used
        try:
            enter = encode.branch(site_va, tramp_va)
            call = encode.branch_link(tramp_va + 4, helper_va)
            leave = encode.branch(tramp_va + 12, site_va + 4)
        except encode.EncodeError as error:
            raise IslandError("island_out_of_branch_range") from error
        tramp_words = (encode.str_sp_pre(30, -frame), call, encode.ldr_sp_post(30, frame), leave)
        if new_helper:
            self.helpers[key] = dict(word=key, helper_va=helper_va,
                                     helper_fileoff=helper_off, words=helper_words)
        record = dict(island_va=tramp_va, island_fileoff=tramp_off, helper_va=helper_va,
                      site_word=enter, words=tramp_words)
        self.used += helper_size + tramp_size
        self.islands.append(record)
        return record


def exclusive_analysis(insns, proven, tables) -> dict:
    """Local reservation reachability and unresolved transfers, kept separate.

    An island adds two taken branches and, for bodies that spill, memory
    accesses. Inside an exclusive sequence either may prevent the store from
    ever succeeding (Arm DDI 0487, B2.9.5), so such sites are not moved.

    Follow direct callees as well as their return continuations: a call does
    not clear the reservation. A RET is not a proved edge back to any one
    callsite, and a function can itself establish a reservation before
    returning. Keep those returns, unknown computed transfers and edges out of
    proven code as explicit escapes. Any such escape prevents island placement
    throughout the supplied domain; it does not make every address locally
    reachable or prove an external caller's entry state.

    This scan adds no code roots. All traversed instructions must already
    belong to the CFG proof. Store-exclusive, CLREX and existing exceptions
    terminate a live path. A callee reset is not used to clear its caller's
    continuation without a separate return-state proof.
    """
    jumps = {table["dispatch"]: table["targets"] for table in tables}
    work = [(pc + 4, pc) for pc in proven if insns[pc][0] in LOAD_EXCLUSIVE]
    live, escaped = set(), set()

    def escape(source, reason, target=None):
        escaped.add((source, reason, target))

    while work:
        pc, source = work.pop()
        if pc not in proven:
            escape(source, "leaves proven instruction domain", pc)
            continue
        if pc in live:
            continue
        if pc & 3:
            raise ValueError("unaligned proven instruction in Sosetta reservation analysis")
        live.add(pc)
        mnemonic, operands = insns[pc]
        if mnemonic in END_EXCLUSIVE:
            continue
        if mnemonic in cfg.CALLS:
            target = cfg.TARGET.search(operands) if mnemonic == "bl" else None
            if target:
                work.append((int(target.group(1), 0), pc))
            else:
                escape(pc, "unresolved call with live reservation")
            work.append((pc + 4, pc))
            continue
        if mnemonic in cfg.STOPS:
            escape(pc, "return with live reservation")
            continue
        if mnemonic in cfg.INDIRECT:
            targets = jumps.get(pc)
            if targets:
                work.extend((target, pc) for target in targets)
            else:
                escape(pc, "unknown indirect branch with live reservation")
            continue
        target = cfg.TARGET.search(operands)
        direct = mnemonic == "b" or mnemonic.startswith(("b.", "bc.")) or mnemonic in cfg.CONDITIONAL
        if direct:
            if target:
                work.append((int(target.group(1), 0), pc))
            else:
                escape(pc, "unresolved branch with live reservation")
        if mnemonic != "b":
            work.append((pc + 4, pc))
    escapes = [dict(va=hex(pc), reason="unsupported exclusive-state escape: " + reason,
                    **({"target": hex(target)} if target is not None else {}))
               for pc, reason, target in sorted(
                   escaped, key=lambda row: (row[0], row[1], -1 if row[2] is None else row[2]))]
    return dict(live=live, escapes=escapes)


def live_exclusive(insns, proven, tables) -> set[int]:
    """Addresses not proved safe for islands, including unresolved live escapes.

    Use :func:`exclusive_analysis` when reporting the distinction between local
    reachability and conservative retention caused by an unresolved transfer.
    """
    analysis = exclusive_analysis(insns, proven, tables)
    return set(proven) if analysis["escapes"] else analysis["live"]
