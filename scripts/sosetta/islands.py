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
    """Sequential island placement inside one pool."""

    def __init__(self, pool: Pool | None):
        self.pool, self.used, self.islands = pool, 0, []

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


def live_exclusive(insns, proven, tables) -> set[int]:
    """Proven addresses that can execute between a load-exclusive and its store.

    An island adds two taken branches and, for bodies that spill, memory
    accesses. Inside an exclusive sequence either may prevent the store from
    ever succeeding (Arm DDI 0487, B2.9.5), so such sites are not moved. The
    walk follows both edges of conditional branches and decoded jump tables,
    keeps a reservation live across calls, and stops at a store-exclusive,
    CLREX, exception, return or unresolved indirect branch.
    """
    jumps = {table["dispatch"]: table["targets"] for table in tables}
    work = [pc + 4 for pc in proven if insns[pc][0] in LOAD_EXCLUSIVE]
    live = set()
    while work:
        pc = work.pop()
        if pc in live or pc not in proven:
            continue
        live.add(pc)
        mnemonic, operands = insns[pc]
        if mnemonic in END_EXCLUSIVE or mnemonic in cfg.STOPS:
            continue
        if mnemonic in cfg.INDIRECT:
            work.extend(jumps.get(pc, ()))
            continue
        target = cfg.TARGET.search(operands)
        direct = mnemonic == "b" or mnemonic.startswith(("b.", "bc.")) or mnemonic in cfg.CONDITIONAL
        if direct and target:
            work.append(int(target.group(1), 0))
        if mnemonic != "b":
            work.append(pc + 4)
    return live
