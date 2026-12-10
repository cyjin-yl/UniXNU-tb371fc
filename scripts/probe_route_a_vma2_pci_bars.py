#!/usr/bin/env python3
"""Check, from macOS 27.3's VirtualMac2,1 kernelcache, that the guest itself
lays out the BARs of a device on the vmapple-shaped PCIe host: no firmware
or QEMU pre-assignment is needed.

Reads the same decompressed kernelcache.release.vma2 as
probe_route_a_vma2_pcie.py and reuses its Mach-O readers. Nothing is
executed and no Apple bytes are written: the output is symbol names,
vtable slot offsets, C strings and addresses. Every claim is re-derived
from the input, and the script fails if one does not hold.

The claims (see docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md, M1):
  1. AppleVirtualPlatformPCIE::configure reads the ADT property "ranges"
     (a virtual call that resolves, in the class's own vtable, to
     IORegistryEntry::copyProperty(const char *)) and gives each entry to
     the virtual slot that resolves to
     IOPCIBridge::addBridgeMemoryRange(start, length, host), with host
     true. No slot it calls resolves to addBridgePrefetchableMemoryRange:
     every window is a plain memory range.
  2. It then calls IOPCIHostBridge::configure through IOPCIHostBridge's
     vtable: the class is a host bridge, which IOPCIBridge::start hands to
     IOPCIConfigurator (addHostBridge, which runs a boot configure).
  3. IOPCIConfigurator::doConfigure iterates "scan total", "allocate"
     (with allocateProc) and "finalize": the boot configure allocates.
  4. IOPCIConfigurator::bridgeGetRange gives a prefetchable BAR (type 1)
     the bridge's memory range (type 0) when the bridge has no prefetchable
     one, so reims-graphics-pci's 64-bit prefetchable BAR 2 is placed in a
     plain memory window.

The type numbers and the order of doConfigure's passes are read against
Apple's open-source IOPCIFamily (tag IOPCIFamily-726.100.6:
IOKit/pci/IOPCIConfigurator.h, IOPCIConfigurator.cpp doConfigure,
bridgeGetRange, addHostBridge; IOPCIBridge.cpp IOPCIBridge::start); the
binary's own code is what this script checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from probe_route_a_vma2_pcie import (AVP, LC_SEGMENT_64, PCI, commands, cstrings, fail,
                                     fileset, sections)

LC_SYMTAB = 0x2
CONFIGURE = '__ZN24AppleVirtualPlatformPCIE9configureEP9IOService'
VTABLE = '__ZTV24AppleVirtualPlatformPCIE'
HOST_VTABLE = '__ZTV15IOPCIHostBridge'
COPY_PROPERTY = '__ZNK15IORegistryEntry12copyPropertyEPKc'
ADD_MEMORY = '__ZN11IOPCIBridge20addBridgeMemoryRangeEyyb'
PREFETCHABLE = '__ZN11IOPCIBridge32addBridgePrefetchableMemoryRange'
HOST_CONFIGURE = '__ZN15IOPCIHostBridge9configureEP9IOService'
DO_CONFIGURE = '__ZN17IOPCIConfigurator11doConfigureEj'
ALLOCATE_PROC = '__ZN17IOPCIConfigurator12allocateProcEPvP16IOPCIConfigEntry'
GET_RANGE = '__ZN17IOPCIConfigurator14bridgeGetRangeEP16IOPCIConfigEntryj'
PASSES = ['scan total', 'allocate', 'finalize']
RETAB = 0xd65f0fff
MOV_W3_1 = 0x52800023
LDR_X0_X1_PREFETCH = 0xf9405020   # ldr x0, [x1, #0xa0]: the type-1 range
LDR_X0_X1_MEMORY = 0xf9404c20     # ldr x0, [x1, #0x98]: the type-0 range


def symbols(raw, entries):
    """Defined symbols of every fileset entry: name -> address."""
    out = {}
    for base in entries.values():
        for cmd, at in commands(raw, base):
            if cmd != LC_SYMTAB:
                continue
            symoff, nsyms, stroff, _ = struct.unpack_from('<IIII', raw, at + 8)
            for i in range(nsyms):
                strx, ntype, _, _, value = struct.unpack_from('<IBBHQ', raw, symoff + 16 * i)
                if value and ntype & 0xe:
                    end = raw.index(b'\0', stroff + strx)
                    out.setdefault(raw[stroff + strx:end].decode('latin1'), value)
    return out


class Image:
    """The fileset's virtual addresses, and its chained kernel-cache pointers:
    the low 30 bits of a pointer are the target's offset from the first
    segment."""

    def __init__(self, raw):
        self.raw = raw
        self.segments = []
        for cmd, at in commands(raw, 0):
            if cmd == LC_SEGMENT_64:
                vmaddr, vmsize, fileoff, _ = struct.unpack_from('<QQQQ', raw, at + 24)
                if vmsize:
                    self.segments.append((vmaddr, vmsize, fileoff))
        self.base = min(s[0] for s in self.segments)

    def word(self, va, size=4):
        for vmaddr, vmsize, fileoff in self.segments:
            if vmaddr <= va < vmaddr + vmsize:
                return struct.unpack_from('<I' if size == 4 else '<Q', self.raw,
                                          fileoff + va - vmaddr)[0]
        fail(f'address {va:#x} is in no segment')

    def pointer(self, va):
        return self.base + (self.word(va, 8) & 0x3FFFFFFF)

    def words(self, va, limit):
        """Instruction words from va up to and including the first retab."""
        out = []
        for i in range(limit):
            w = self.word(va + 4 * i)
            out.append(w)
            if w == RETAB:
                return out
        fail(f'no retab within {limit} instructions of {va:#x}')


def adrp_page(word, pc):
    imm = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('kernelcache', type=Path, help='decompressed kernelcache.release.vma2')
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--meta', default='{}', help='JSON object merged in as provenance')
    args = ap.parse_args()
    raw = args.kernelcache.read_bytes()
    if raw[:4] != b'\xcf\xfa\xed\xfe' or struct.unpack_from('<I', raw, 12)[0] != 12:
        fail('input is not a Mach-O fileset')
    entries = fileset(raw)
    for bundle in (AVP, PCI):
        if bundle not in entries:
            fail(f'{bundle} is not in the fileset')
    syms = symbols(raw, entries)
    names = {}
    for name, va in syms.items():
        names.setdefault(va, name)
    for name in (CONFIGURE, VTABLE, HOST_VTABLE, COPY_PROPERTY, ADD_MEMORY, HOST_CONFIGURE,
                 DO_CONFIGURE, ALLOCATE_PROC, GET_RANGE):
        if name not in syms:
            fail(f'symbol {name} is missing')
    img = Image(raw)

    # Claims 1 and 2: AppleVirtualPlatformPCIE::configure.
    start = syms[CONFIGURE]
    code = img.words(start, 400)
    # A virtual call: ldr x16, [xN] loads object xN's vtable, movz x17 gives
    # the slot. Only calls on this (x0 at entry) and on the provider (x1) are
    # resolved: through this class's vtable, whose IORegistryEntry slots are
    # every registry entry's. Calls on other objects (the property's OSData)
    # are listed by slot alone.
    roles = {0: 'this', 1: 'provider'}
    slots = {}
    regs = {}
    adds = {}
    host_slot = None
    obj = None
    for i, w in enumerate(code):
        pc = start + 4 * i
        if w & 0xFFE0FFE0 == 0xAA0003E0:            # mov xd, xm
            rd, rm = w & 31, (w >> 16) & 31
            if rm in roles and rm in (0, 1) and i < 16:
                roles[rd] = roles[rm]
        if w & 0xFFFFFC1F == 0xF9400010:            # ldr x16, [xN]
            obj = roles.get((w >> 5) & 31, 'other')
        if w & 0xFFE0001F == 0xD2800011:            # movz x17, #imm: a vtable slot
            slot = (w >> 5) & 0xFFFF
            target = (names.get(img.pointer(syms[VTABLE] + 16 + slot), '?')
                      if obj in ('this', 'provider') else 'not resolved')
            entry = slots.setdefault((obj, slot), {'object': obj, 'slot': hex(slot),
                                                   'resolves_to': target, 'at': []})
            entry['at'].append(hex(pc))
        if (w & 0xFC000000 == 0x94000000                        # bl
                or w & 0xFFFFF800 in (0xD63F0800, 0xD73F0800)    # blraa, blrab, blraaz...
                or w & 0xFFFFFC1F == 0xD63F0000):                # blr
            roles = {r: v for r, v in roles.items() if r >= 19}  # x0-x18 are the callee's
        if w & 0x9F000000 == 0x90000000:            # adrp
            regs[w & 31] = adrp_page(w, pc)
        elif w & 0xFFC00000 == 0x91000000:          # add xd, xn, #imm
            rd, rn = w & 31, (w >> 5) & 31
            if isinstance(regs.get(rn), int):
                adds[pc] = regs[rn] + ((w >> 10) & 0xFFF)
        if w & 0xFFC00000 == 0xF9400000:            # ldr xt, [xn, #imm]
            rt, rn, off = w & 31, (w >> 5) & 31, ((w >> 10) & 0xFFF) * 8
            if isinstance(regs.get(rn), tuple):     # a slot of IOPCIHostBridge's vtable
                host_slot = (off, names.get(img.pointer(regs[rn][1] + off), '?'), hex(pc))
                regs[rt] = None
            elif isinstance(regs.get(rn), int):     # a GOT entry
                vt = img.pointer(regs[rn] + off)
                regs[rt] = ('vtable', vt) if names.get(vt) == HOST_VTABLE else None
    resolved = {(v['object'], v['resolves_to']) for v in slots.values()}
    if ('provider', COPY_PROPERTY) not in resolved:
        fail('configure does not call copyProperty(const char *) on its provider')
    if ('this', ADD_MEMORY) not in resolved:
        fail('configure does not call addBridgeMemoryRange(start, length, host) on itself')
    if any(r.startswith(PREFETCHABLE) for _, r in resolved):
        fail('configure adds a prefetchable memory range')
    add_slot = next(k for k, v in slots.items() if v['resolves_to'] == ADD_MEMORY)
    for at in slots[add_slot]['at']:
        i = (int(at, 16) - start) // 4
        if MOV_W3_1 not in code[max(0, i - 8):i + 8]:
            fail(f'the addBridgeMemoryRange call at {at} is not given host = true')
    ranges = cstrings(raw, sections(raw, entries[AVP])).get('ranges')
    if ranges is None:
        fail(f'{AVP} lacks the C string "ranges"')
    copy_slot = next(k for k, v in slots.items() if v['resolves_to'] == COPY_PROPERTY)
    for at in slots[copy_slot]['at']:
        near = [v for pc, v in adds.items() if 0 < pc - int(at, 16) <= 32]
        if ranges not in near:
            fail(f'the copyProperty call at {at} is not given "ranges"')
    if host_slot is None or host_slot[1] != HOST_CONFIGURE:
        fail(f'configure does not call {HOST_CONFIGURE} through {HOST_VTABLE}: {host_slot}')

    # Claim 3: IOPCIConfigurator::doConfigure runs the allocate pass.
    pci_strings = cstrings(raw, sections(raw, entries[PCI]))
    for s in PASSES:
        if s not in pci_strings:
            fail(f'{PCI} lacks the C string "{s}"')
    start = syms[DO_CONFIGURE]
    code = img.words(start, 400)
    seen = []
    regs = {}
    for i, w in enumerate(code):
        pc = start + 4 * i
        if w & 0x9F000000 == 0x90000000:
            regs[w & 31] = adrp_page(w, pc)
        elif w & 0xFFC00000 == 0x91000000:          # add xd, xn, #imm
            rd, rn, imm = w & 31, (w >> 5) & 31, (w >> 10) & 0xFFF
            if rn in regs:
                va = regs[rn] + imm
                for s in PASSES:
                    if pci_strings[s] == va:
                        seen.append((s, hex(pc)))
                if names.get(va) == ALLOCATE_PROC:
                    seen.append(('allocateProc', hex(pc)))
    order = [s for s, _ in seen]
    if order[-4:] != ['scan total', 'allocate', 'allocateProc', 'finalize']:
        fail(f'doConfigure passes are {order}')

    # Claim 4: bridgeGetRange falls back from prefetchable to memory.
    start = syms[GET_RANGE]
    code = []
    for i in range(32):
        code.append(img.word(start + 4 * i))
        if len(code) > 1 and code[-1] & 0xFFFFFC1F == 0xD65F0000 and LDR_X0_X1_MEMORY in code:
            break
    fallback = None
    for i, w in enumerate(code[:-1]):
        nxt = code[i + 1]
        if w == LDR_X0_X1_PREFETCH and nxt & 0xFF00001F == 0xB4000000:   # cbz x0
            imm = (nxt >> 5) & 0x7FFFF
            target = start + 4 * (i + 1) + 4 * (imm - (1 << 19) if imm & (1 << 18) else imm)
            if img.word(target) == LDR_X0_X1_MEMORY:
                fallback = {'prefetchable_load': hex(start + 4 * i), 'cbz': hex(start + 4 * (i + 1)),
                            'memory_load': hex(target)}
    if fallback is None:
        fail('bridgeGetRange has no prefetchable-to-memory fallback')

    evidence = {
        'schema': 'route-a-macos27-vma2-pci-bar-allocation-evidence-v1',
        **json.loads(args.meta),
        'input': {'name': 'kernelcache.release.vma2 (decompressed)', 'bytes': len(raw),
                  'sha256': hashlib.sha256(raw).hexdigest()},
        'host_bridge_configure': {
            'function': CONFIGURE, 'address': hex(syms[CONFIGURE]),
            'vtable': VTABLE,
            'virtual_calls': sorted(slots.values(), key=lambda v: v['at'][0]),
            'ranges_entry_added_as': ADD_MEMORY + ' with host = true',
            'super_configure': {'vtable': HOST_VTABLE, 'slot': hex(host_slot[0]),
                                'resolves_to': host_slot[1], 'at': host_slot[2]},
        },
        'configurator_passes': {'function': DO_CONFIGURE, 'loads_in_order': seen},
        'prefetchable_falls_back_to_memory': {'function': GET_RANGE, **fallback},
        'reference_source': 'apple-oss-distributions/IOPCIFamily tag IOPCIFamily-726.100.6 '
                            '(type numbers and pass order; not the same build as the binary)',
        'conclusion': 'the guest allocates BARs from the host bridge ranges at boot; a '
                      'prefetchable 64-bit BAR goes into a plain memory window; QEMU need not '
                      'pre-assign BARs',
        'not_executed': 'static read; no driver ran, no Apple bytes are in this record',
    }
    args.output.write_text(json.dumps(evidence, indent=2) + '\n')
    print('all claims hold')


if __name__ == '__main__':
    sys.exit(main())
