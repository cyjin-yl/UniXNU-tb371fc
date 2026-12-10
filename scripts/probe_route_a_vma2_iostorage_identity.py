#!/usr/bin/env python3
"""Check that macOS 27.3's VirtualMac2,1 kernelcache (vma2) carries the
same members as the mac17j kernelcache where Route A reviewed them, so that
each review moves to vma2 by address translation alone.

The M1 QEMU lane builds its fileset from vma2
(docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md, M1). Two reviews are bound to
mac17j's SHA-256 and addresses:

  - com.apple.iokit.IOStorageFamily: the native provider-imports contract
    (scripts/route_a_native_provider_imports.py, APPROVED_CONTRACTS
    0878cdcb...).
  - com.apple.driver.AppleMobileFileIntegrity: the early-security initializer
    ABI (scripts/build_route_a_fileset.py, MACOS_AMFI_*). Its vma2 copy,
    VMA2_AMFI_*, must be exactly the reviewed functions moved by the proven
    shift: the same symbols, sizes and registration calls (claim 4).

The script reads both decompressed kernelcaches and fails unless, for each
member, every one of these holds:

  1. The member has the same segments and sections, with the same sizes,
     in both. Each segment sits at one constant address shift.
  2. Every code unit pairs by index with one of the same length, at the
     __TEXT_EXEC shift. A unit is a function (LC_FUNCTION_STARTS) or
     __auth_stubs, which has no function starts. Every instruction is
     byte-identical, except those whose bytes encode an address. Each of those resolves, in both caches, to the
     same place: the same member, segment and offset, or, in the kernel,
     the same symbol. That covers B/BL targets and ADRP pages through their
     ADD and immediate-offset load/store uses (single, pair, unscaled, pre-
     and post-index). A register-offset access may index a checked ADRP+ADD
     address, and an exclusive, acquire/release or atomic access may use one
     as is. Any other load/store of an ADRP value fails. ADRP values are
     followed by a forward dataflow over the function's direct branches. An
     instruction sees a value only if every incoming path agrees on it,
     whichever ADRP produced it. Calls clear x0-x18 and x30, and loads and
     stores clear every register they may write.
  3. Every chained-fixup site in __TEXT, __DATA and __DATA_CONST is at the
     same offset, with the same authentication key, diversity and address
     diversity. It resolves to the same member offset, or to the same kernel
     symbol. Every other byte is identical, except for two things that
     encode the member's own load address: the member's Mach-O header and
     kmod_info.address.
  4. (AMFI) The builder's own review_early_security holds on both inputs
     for their pinned profiles: complete functions, digests, symbols and the
     wrapper's call. Each reviewed mac17j function, moved by the __TEXT_EXEC
     shift, is the vma2 function pinned in VMA2_AMFI_FUNCTIONS, with the same
     size and symbol. Each recorded registration call is a BL in both, at
     the moved address, and both reach the same callee.

Nothing is executed and no Apple bytes are written. The output is counts,
addresses and kernel symbol names.
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

import build_route_a_fileset as fileset
from route_a_fileset_image import header, member, function_starts, kernel_fixups
from route_a_native_provider_imports import APPROVED_CONTRACTS

IOSTORAGE = 'com.apple.iokit.IOStorageFamily'
KERNEL = 'com.apple.kernel'
MAC17J_SHA256 = 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9'
VMA2_SHA256 = 'afaf59fa53f9345e092511e5e9f07b7a6c53a17ca29c596525f3837d9baa52a8'
KMOD_ADDRESS = 0x9c   # kmod_info is #pragma pack(4): next, info_version, id, name[64],
                      # version[64], reference_count, reference_list, address


def fail(message):
    sys.exit('probe_route_a_vma2_iostorage_identity: ' + message)


class Cache:
    def __init__(self, path, expected):
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        if self.sha256 != expected:
            fail(f'{path.name}: SHA-256 {self.sha256} is not the pinned {expected}')
        self.root = header(self.data)
        self.fixups = kernel_fixups(self.data, self.root)
        self.spans = []
        for ident in self.root.entries:
            for seg in member(self.data, self.root, ident).segments:
                if seg['size']:
                    self.spans.append((seg['va'], seg['va'] + seg['size'], ident, seg['name']))
        self.spans.sort()
        kernel = member(self.data, self.root, KERNEL)
        if 2 not in kernel.commands:
            fail('the kernel has no symbol table')
        pos, _ = kernel.commands[2][0]
        symoff, nsyms, stroff, _ = struct.unpack_from('<4I', self.data, pos + 8)
        self.symbols = {}
        for i in range(nsyms):
            name, kind, _, _, value = struct.unpack_from('<IBBHQ', self.data, symoff + 16 * i)
            if kind & 0xe0 or kind & 0xe != 0xe or not value:
                continue
            end = self.data.index(b'\0', stroff + name)
            self.symbols.setdefault(value, set()).add(self.data[stroff + name:end].decode())

    def units(self, item):
        """Every code byte of a member is in one unit: a function, or (for
        __auth_stubs, which has no function starts) the run before a
        section's first start."""
        starts = set(function_starts(self.data, item))
        units = []
        for sec in item.code:
            lo, hi = sec['addr'], sec['addr'] + sec['size']
            cuts = sorted({lo} | {a for a in starts if lo <= a < hi}) + [hi]
            for start, end in zip(cuts, cuts[1:]):
                off = item.offset(start, end - start)
                units.append((start, self.data[off:off + end - start]))
        return units, sum(1 for start, _ in units if start not in starts)

    def owner(self, address):
        i = bisect.bisect_right(self.spans, (address, 1 << 64)) - 1
        if i < 0 or not self.spans[i][0] <= address < self.spans[i][1]:
            return None
        lo, _, ident, seg = self.spans[i]
        if ident == KERNEL:
            return (KERNEL, frozenset(self.symbols.get(address, ())))
        return (ident, seg, address - lo)


def same_place(a, b, x, y):
    """Address x in cache a and y in cache b name the same thing."""
    oa, ob = a.owner(x), b.owner(y)
    if oa is None or ob is None or oa[0] != ob[0]:
        return False
    if oa[0] == KERNEL:
        return bool(oa[1] & ob[1])
    return oa == ob


def sext(value, bits):
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def ldst_offset(w):
    """Byte offset of an unsigned-immediate LDR/STR, or None."""
    if w & 0x3B000000 != 0x39000000:
        return None
    size, vector, opc = w >> 30, w >> 26 & 1, w >> 22 & 3
    scale = 4 if vector and opc & 2 else size
    return (w >> 10 & 0xFFF) << scale


def ldst_address(w):
    """(offset added to the base for the access, mask of the non-immediate
    bits) of a load/store with an immediate offset, or None."""
    unsigned = ldst_offset(w)
    if unsigned is not None:
        return unsigned, 0xFFC003FF
    if w & 0x3B200000 == 0x38000000 and w >> 10 & 3 != 2:  # ldur/stur, post-, pre-index
        return (0 if w >> 10 & 3 == 1 else sext(w >> 12 & 0x1FF, 9)), 0xFFE00FFF
    if w & 0x3A000000 == 0x28000000:                      # pairs
        opc, vector = w >> 30, w >> 26 & 1
        scale = 2 + (opc if vector else opc >> 1)
        return (0 if w >> 23 & 3 == 1 else sext(w >> 15 & 0x7F, 7) << scale), 0xFFC07FFF
    return None


def adrp_page(w, pc):
    return (pc & ~0xFFF) + (sext((w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3, 21) << 12)


def add_imm(w):
    return (w >> 10 & 0xFFF) << (12 if w >> 22 & 1 else 0)


def is_adrp(w):
    return w & 0x9F000000 == 0x90000000


def is_add(w):
    return w & 0xFF800000 == 0x91000000                  # add xd, xn, #imm


def ldst_writes(w):
    """Registers a load/store may write: Rt always (conservative for stores),
    Rt2 of a pair (exclusive pairs too), a written-back base, and the status
    or compare registers of a store-exclusive or CAS/CASP."""
    regs = {w & 31}
    if w & 0x3A000000 == 0x28000000:                      # pairs
        regs.add(w >> 10 & 31)
        if w >> 23 & 3 in (1, 3):                         # post-, pre-index
            regs.add(w >> 5 & 31)
    elif w & 0x3B200000 == 0x38000000 and w >> 10 & 3 in (1, 3):   # imm9 post-, pre-index
        regs.add(w >> 5 & 31)
    elif w & 0x3F000000 == 0x08000000:                    # exclusives, ordered, CAS
        rs = w >> 16 & 31                                 # status, or CAS(P) old value
        regs |= {w >> 10 & 31, rs, (rs + 1) & 31}         # LDXP/LDAXP Rt2, CASP Rs+1
    elif w & 0x3E800000 == 0x0C800000:                    # SIMD structures, post-index
        regs.add(w >> 5 & 31)
    return regs


def is_call(w):
    return (w & 0xFC000000 == 0x94000000 or w & 0xFFFFFC1F == 0xD63F0000
            or w & 0xFFFFF800 in (0xD63F0800, 0xD73F0800))


def successors(w, pc, start, end):
    """Direct control flow inside the function. Indirect jumps, returns and
    tail branches leave it; their targets start with nothing known."""
    inside = lambda t: [t] if start <= t < end else []
    if w & 0xFC000000 == 0x14000000:                      # b
        return inside(pc + (sext(w & 0x3FFFFFF, 26) << 2))
    if (w & 0xFFFFFC1F in (0xD61F0000, 0xD65F0000)       # br, ret
            or w & 0xFFFFF800 == 0xD71F0800               # braa, brab
            or w & 0xFFFFF81F == 0xD61F081F               # braaz, brabz
            or w & 0xFFFFFBFF == 0xD65F0BFF):             # retaa, retab
        return []
    if w & 0xFF000010 == 0x54000000 or w & 0x7E000000 == 0x34000000:   # b.cond, cbz/cbnz
        return inside(pc + (sext(w >> 5 & 0x7FFFF, 19) << 2)) + inside(pc + 4)
    if w & 0x7E000000 == 0x36000000:                      # tbz/tbnz
        return inside(pc + (sext(w >> 5 & 0x3FFF, 14) << 2)) + inside(pc + 4)
    return inside(pc + 4)


def transfer(state, wa, wb, xa, xb):
    """Registers whose value is an ADRP page (or page + ADD) in both caches."""
    out = dict(state)
    rn = wa >> 5 & 31
    if is_adrp(wa) and is_adrp(wb) and wa & 31 == wb & 31:
        out[wa & 31] = (adrp_page(wa, xa), adrp_page(wb, xb), frozenset((xa,)), False)
        return out
    if is_add(wa) and wa & 0xFFC003FF == wb & 0xFFC003FF and rn in state:
        va, vb, sites, _ = state[rn]
        out[wa & 31] = (va + add_imm(wa), vb + add_imm(wb), sites, True)   # a full address
        return out
    if ldst_offset(wa) is not None:                       # unsigned offset: no writeback
        out.pop(wa & 31, None)
        return out
    if wa & 0x0A000000 == 0x08000000:                     # other loads and stores
        for reg in ldst_writes(wa):
            out.pop(reg, None)
        return out
    if wa & 0x1C000000 == 0x14000000:                     # branches, exceptions, system
        if wa & 0xFFE00000 == 0xD5200000:
            out.pop(wa & 31, None)                        # mrs, sysl (L = 1) write Rt
        if is_call(wa):
            for reg in [r for r in out if r <= 18 or r == 30]:
                del out[reg]                              # a call keeps only x19-x29
        return out
    out.pop(wa & 31, None)                                # data processing writes Rd
    return out


def compare_function(a, b, pa, pb, ca, cb, kinds):
    n = len(ca) // 4
    wa = struct.unpack(f'<{n}I', ca)
    wb = struct.unpack(f'<{n}I', cb)
    # Forward dataflow over direct control flow; the meet keeps what every
    # incoming path agrees on. A br reaches the function's own `bti j` landing pads (Apple's kernel is
    # built with BTI, so jump-table targets carry one). Code reached in no
    # other way starts with nothing known.
    pads = [k for k in range(n) if wa[k] in (0xD503249F, 0xD50324DF)]
    states, work = {}, []
    while work or len(states) < n:
        if not work:
            k = next(k for k in range(n) if k not in states)
            states[k] = {}
            work.append(k)
        k = work.pop()
        out = transfer(states[k], wa[k], wb[k], pa + 4 * k, pb + 4 * k)
        targets = [(t - pa) // 4 for t in successors(wa[k], pa + 4 * k, pa, pa + len(ca))]
        if wa[k] & 0xFFFFFC1F == 0xD61F0000:              # br: a jump table's dispatch
            targets = pads
        for j in targets:
            if j not in states:
                states[j] = out
            else:
                # Paths agree when the values agree; each keeps its ADRP sites.
                met = {r: v[:2] + (v[2] | out[r][2],) + v[3:] for r, v in states[j].items()
                       if r in out and out[r][:2] + out[r][3:] == v[:2] + v[3:]}
                if met == states[j]:
                    continue
                states[j] = met
            work.append(j)
    used = set()
    for k in range(n):
        xa, xb, state, rn = pa + 4 * k, pb + 4 * k, states.get(k, {}), wa[k] >> 5 & 31
        if is_adrp(wa[k]) and is_adrp(wb[k]) and wa[k] & 31 == wb[k] & 31:
            kinds['adrp' if wa[k] != wb[k] else 'adrp identical'] += 1
            continue
        if wa[k] & 0x7C000000 == 0x14000000 and wb[k] & 0xFC000000 == wa[k] & 0xFC000000:
            ta = xa + (sext(wa[k] & 0x3FFFFFF, 26) << 2)
            tb = xb + (sext(wb[k] & 0x3FFFFFF, 26) << 2)
            if not same_place(a, b, ta, tb):
                fail(f'{hex(xa)}: branch targets {hex(ta)} and {hex(tb)} differ')
            kinds['b/bl' if wa[k] != wb[k] else 'b/bl identical'] += 1
            continue
        la, lb = ldst_address(wa[k]), ldst_address(wb[k])
        if is_add(wa[k]):
            la, lb = (add_imm(wa[k]), 0xFFC003FF), (add_imm(wb[k]), 0xFFC003FF)
        if (rn in state and la is not None and lb is not None and la[1] == lb[1]
                and wa[k] & la[1] == wb[k] & la[1]):
            va, vb = state[rn][0] + la[0], state[rn][1] + lb[0]
            if not same_place(a, b, va, vb):
                fail(f'{hex(xa)}: addresses {hex(va)} and {hex(vb)} differ')
            used |= state[rn][2]
            kind = 'adrp+add' if is_add(wa[k]) else 'adrp+load/store'
            kinds[kind if wa[k] != wb[k] else kind + ' identical'] += 1
            continue
        if (rn in state and state[rn][3] and wa[k] & 0x3B200C00 == 0x38200800
                and wa[k] == wb[k]):                      # [xn, xm]: indexes a checked address
            kinds['adrp+add base, register offset'] += 1
            continue
        if (rn in state and state[rn][3] and wa[k] == wb[k]
                and (wa[k] & 0x3F000000 == 0x08000000      # exclusive, acquire/release
                     or wa[k] & 0x3B200C00 == 0x38200000)):   # atomics: [xn] exactly
            kinds['adrp+add base, no offset'] += 1
            continue
        if rn in state and wa[k] & 0x0A000000 == 0x08000000:
            fail(f'{hex(xa)}: an ADRP value is used by a load/store form this probe does not check')
        if wa[k] != wb[k]:
            fail(f'{hex(xa)}: {wa[k]:08x} and {wb[k]:08x} differ and encode no checked address')
    return used


def compare_member(a, b, provider):
    ma, mb = member(a.data, a.root, provider), member(b.data, b.root, provider)

    # Claim 1: geometry.
    segments = []
    for sa, sb in zip(ma.segments, mb.segments, strict=True):
        if sa['name'] != sb['name']:
            fail(f'{provider}: segment order differs')
        if sa['name'] == '__LINKEDIT':          # the collection's shared link edit
            continue
        if (sa['size'], sa['filesize']) != (sb['size'], sb['filesize']):
            fail(f'{provider}: {sa["name"]} sizes differ')
        segments.append({'name': sa['name'], 'bytes': sa['size'], 'mac17j': hex(sa['va']),
                         'vma2': hex(sb['va']), 'shift': sb['va'] - sa['va']})
    sections = [(s['segment'], s['name'], s['size']) for s in ma.sections]
    if sections != [(s['segment'], s['name'], s['size']) for s in mb.sections]:
        fail(f'{provider}: sections differ')

    # Claim 2: code.
    (ua, stubs), (ub, _) = a.units(ma), b.units(mb)
    if len(ua) != len(ub):
        fail(f'{provider}: code unit counts differ')
    kinds, adrp_differs, adrp_used, raw_same = Counter(), 0, set(), 0
    shift = {s['name']: s['shift'] for s in segments}['__TEXT_EXEC']
    for (pa, ca), (pb, cb) in zip(ua, ub):
        if len(ca) != len(cb) or pb - pa != shift:
            fail(f'code unit {hex(pa)} has no partner of its length at the segment shift')
        raw_same += ca == cb
        adrp_used |= compare_function(a, b, pa, pb, ca, cb, kinds)
    for (pa, ca), (pb, cb) in zip(ua, ub):
        for k in range(0, len(ca), 4):
            if ca[k:k + 4] != cb[k:k + 4] and struct.unpack_from('<I', ca, k)[0] & 0x9F000000 == 0x90000000:
                adrp_differs += 1
                if pa + k not in adrp_used:
                    fail(f'{hex(pa + k)}: a differing ADRP has no checked use')

    # Claim 3: data and fixups.
    pointers = Counter()
    hdr = 32 + struct.unpack_from('<I', a.data, ma.at + 20)[0]
    for sa, sb in zip(ma.segments, mb.segments):
        if sa['name'] not in ('__TEXT', '__DATA', '__DATA_CONST'):
            continue
        ba = bytearray(a.data[sa['fileoff']:sa['fileoff'] + sa['filesize']])
        bb = bytearray(b.data[sb['fileoff']:sb['fileoff'] + sb['filesize']])
        fa = {s - sa['va']: v for s, v in a.fixups.items() if sa['va'] <= s < sa['va'] + sa['filesize']}
        fb = {s - sb['va']: v for s, v in b.fixups.items() if sb['va'] <= s < sb['va'] + sb['filesize']}
        if set(fa) != set(fb):
            fail(f'{provider} {sa["name"]}: fixup sites differ')
        for off in fa:
            if fa[off][1:] != fb[off][1:]:
                fail(f'{provider} {sa["name"]}+{hex(off)}: pointer authentication differs')
            if not same_place(a, b, fa[off][0], fb[off][0]):
                fail(f'{provider} {sa["name"]}+{hex(off)}: pointer targets differ')
            where = a.owner(fa[off][0])[0]
            pointers[(sa['name'], 'kernel symbol' if where == KERNEL else
                      'own member' if where == provider else where)] += 1
            ba[off:off + 8] = bb[off:off + 8] = bytes(8)
        if sa['name'] == '__TEXT':
            ba[:hdr] = bb[:hdr] = bytes(hdr)
        if sa['name'] == '__DATA':
            if (struct.unpack_from('<Q', ba, KMOD_ADDRESS)[0] != ma.base
                    or struct.unpack_from('<Q', bb, KMOD_ADDRESS)[0] != mb.base):
                fail(f'{provider}: kmod_info.address is not the member base')
            ba[KMOD_ADDRESS:KMOD_ADDRESS + 8] = bb[KMOD_ADDRESS:KMOD_ADDRESS + 8] = bytes(8)
        if ba != bb:
            fail(f'{provider} {sa["name"]}: bytes outside fixups differ')

    return shift, {
        '1_geometry': {'segments': segments, 'sections': len(sections)},
        '2_code': {
            'units': len(ua),
            'units_without_function_start': stubs,
            'code_bytes': sum(len(c) for _, c in ua),
            'units_byte_identical': raw_same,
            'address_encodings_checked': dict(sorted(kinds.items())),
            'differing_adrp_all_used': adrp_differs,
        },
        '3_data': {
            'fixups': [{'segment': s, 'target': t, 'count': n}
                       for (s, t), n in sorted(pointers.items())],
            'masked_layout_words': ['member Mach-O header (' + str(hdr) + ' bytes)',
                                    'kmod_info.address at __DATA+' + hex(KMOD_ADDRESS)],
        },
    }


def bl_target(cache, address):
    item = member(cache.data, cache.root, fileset.AMFI_PROVIDER)
    w, = struct.unpack_from('<I', cache.data, item.offset(address, 4))
    if w & 0xFC000000 != 0x94000000:
        fail(f'{hex(address)}: the recorded registration call is not a BL')
    return address + (sext(w & 0x3FFFFFF, 26) << 2)


def amfi_moves(a, b, shift):
    """Claim 4: vma2's pinned early-AMFI ABI is the reviewed one, moved, and
    holds on the actual bytes of both collections."""
    reviewed = fileset.MACOS_AMFI_PROFILES[MAC17J_SHA256]
    lane = fileset.MACOS_AMFI_PROFILES[VMA2_SHA256]
    # The builder's own check: complete functions at the pinned addresses,
    # their digests and symbols, and the wrapper's call and int return.
    checked = {}
    for cache, profile in ((a, reviewed), (b, lane)):
        try:
            checked[cache.sha256] = fileset.review_early_security(
                cache.data, cache.root, {fileset.AMFI_PROVIDER},
                {fileset.AMFI_PROVIDER: profile['initializer']})
        except ValueError as error:
            fail(f'{cache.sha256[:12]}: pinned early-AMFI ABI does not hold: {error}')
    moved = []
    for ra, rb, name in zip(checked[a.sha256]['functions'], checked[b.sha256]['functions'],
                            fileset.MACOS_AMFI_SYMBOLS, strict=True):
        pa, pb = int(ra['address'], 16), int(rb['address'], 16)
        if pb - pa != shift or ra['size'] != rb['size'] or not ra['symbol'] == rb['symbol'] == name:
            fail(f'{name}: the pinned vma2 function is not the reviewed one moved')
        moved.append({'symbol': name, 'mac17j': hex(pa), 'vma2': hex(pb), 'bytes': rb['size'],
                      'vma2_sha256': rb['sha256']})
    calls = {}
    for key, at in reviewed['registration_path'].items():
        to = lane['registration_path'][key]
        if to - at != shift:
            fail(f'{key}: the pinned vma2 call is not the reviewed one moved')
        ta, tb = bl_target(a, at), bl_target(b, to)
        if not same_place(a, b, ta, tb):
            fail(f'{key}: the two calls reach different callees')
        calls[key] = {'mac17j': hex(at), 'vma2': hex(to), 'callee_mac17j': hex(ta),
                      'callee_vma2': hex(tb)}
    return {'checked_with': 'build_route_a_fileset.review_early_security on both inputs',
            'functions': moved, 'registration_calls': calls}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('mac17j', type=Path, help='decompressed kernelcache.release.mac17j')
    ap.add_argument('vma2', type=Path, help='decompressed kernelcache.release.vma2')
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--meta', default='{}', help='JSON object merged in as provenance')
    args = ap.parse_args()
    contracts = sorted(k for k, c in APPROVED_CONTRACTS.items()
                       if c['source_sha256'] == MAC17J_SHA256 and c['provider'] == IOSTORAGE)
    if not contracts:
        fail('no approved IOStorageFamily contract is bound to the mac17j kernelcache')
    if fileset.MACOS_AMFI_SOURCE_SHA256 != MAC17J_SHA256 or VMA2_SHA256 not in fileset.MACOS_AMFI_PROFILES:
        fail('the reviewed early-AMFI ABI is not bound to mac17j with a vma2 profile')
    a, b = Cache(args.mac17j, MAC17J_SHA256), Cache(args.vma2, VMA2_SHA256)
    members = {}
    _, members[IOSTORAGE] = compare_member(a, b, IOSTORAGE)
    members[IOSTORAGE]['review'] = {'kind': 'native provider-imports contract',
                                    'approved_contracts_bound_to_mac17j': contracts}
    shift, members[fileset.AMFI_PROVIDER] = compare_member(a, b, fileset.AMFI_PROVIDER)
    members[fileset.AMFI_PROVIDER]['review'] = {'kind': 'early-security initializer ABI',
                                                'pinned_as': 'build_route_a_fileset.py MACOS_AMFI_* / VMA2_AMFI_*'}
    members[fileset.AMFI_PROVIDER]['4_reviewed_abi_moved'] = amfi_moves(a, b, shift)

    out = json.loads(args.meta)
    out.update({
        'schema': 'route-a-macos27-vma2-member-identity-evidence-v1',
        'probe': 'scripts/probe_route_a_vma2_iostorage_identity.py',
        'inputs': {
            'mac17j': {'name': 'kernelcache.release.mac17j (decompressed)',
                       'bytes': len(a.data), 'sha256': a.sha256},
            'vma2': {'name': 'kernelcache.release.vma2 (decompressed)',
                     'bytes': len(b.data), 'sha256': b.sha256},
        },
        'members': members,
        'conclusion': ('vma2 carries both reviewed members unchanged: the same code and data '
                       'at other addresses. The IOStorageFamily contract moves to vma2 by '
                       'mapping each mac17j address by its segment shift and recomputing '
                       'the object digests of bodies that encode an address; its digest still '
                       'has to come from the native relink. The early-AMFI ABI has moved '
                       'already: VMA2_AMFI_* are the reviewed functions and calls at the '
                       'shifted addresses.'),
    })
    args.output.write_text(json.dumps(out, indent=1) + '\n')
    print(json.dumps({m: {'units': c['2_code']['units'],
                          'fixups': sum(f['count'] for f in c['3_data']['fixups'])}
                      for m, c in members.items()}, indent=1))


if __name__ == '__main__':
    main()
