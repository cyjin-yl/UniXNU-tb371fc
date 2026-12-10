#!/usr/bin/env python3
"""Check, from macOS 27.3's VirtualMac2,1 kernelcache, which Apple drivers
take a vmapple-shaped PCIe host (GPEX ECAM plus a GICv2m MSI frame).

Reads only kernelcache.release.vma2 from the official 26C5035r IPSW, LZFSE
payload already decompressed (the Mach-O fileset). Nothing is executed and
no Apple bytes are written: the output is bundle identifiers, matching
personalities, C strings and hashes. Every claim is re-derived from the
input, and the script fails if one does not hold.

The claims (see docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md, M1):
  1. The fileset carries AppleARMGIC, AppleVirtualPlatform and IOPCIFamily.
  2. AppleARMGICv3 matches an AppleARMIODevice named ARM,gicv3 and registers
     itself as an interrupt controller under the provider's
     InterruptControllerName.
  3. AppleVirtualPlatformPCIE matches an AppleARMIODevice named
     pcie,vmapple1. Its code loads the ADT properties
     device-interrupt-parent, msi-frame-index and ranges, and it maps ECAM.
  4. AppleVirtualPlatformPCIEMSIController hands out vectors in a
     [base, base + count) range checked against a type register, and finds
     its parent interrupt controller by name: the GICv2m frame's MSI_TYPER
     and the GIC.

  5. The exact contract, from fixed instruction sequences in
     AppleVirtualPlatform's code (see SEQUENCES): the MSI controller maps
     reg[msi-frame-index] of the interrupt parent, reads MSI_TYPER at +8,
     asserts bit 31, takes the first vector from bits 28:16 and the count
     from bits 12:0, and gives every vector the frame address + 0x40
     (MSI_SETSPI_NS). The PCIe host wants #address-cells 3 and
     #size-cells 2, reads ranges as 28-byte entries, and uses each entry's
     PCI address and size only: the CPU address cells are never read, so
     the windows must be 1:1.

It also lists the kexts AppleARMGIC and AppleVirtualPlatform pull in
(OSBundleLibraries, transitively, kernel KPIs left out): what a fileset
must carry beside them. And, since Route A's fileset emitter converts one
source collection paired with the native kernel by symbol names, it counts
the symbols the vma2 kernel and the three drivers keep, and which of the
staged macOS roots (route_a_macos_adt.MACOS_CLOSURES) vma2 lacks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import sys

from route_a_macos_adt import MACOS_CLOSURES

LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
GIC = 'com.apple.driver.AppleARMGIC'
AVP = 'com.apple.driver.AppleVirtualPlatform'
PCI = 'com.apple.iokit.IOPCIFamily'
PERSONALITIES = {
    (GIC, 'AppleARMGICv3'): {'IOClass': 'AppleARMGICv3', 'IONameMatch': 'ARM,gicv3',
                             'IOProviderClass': 'AppleARMIODevice'},
    (AVP, 'AppleVirtualPlatformPCIE'): {'IOClass': 'AppleVirtualPlatformPCIE',
                                        'IONameMatch': 'pcie,vmapple1',
                                        'IOProviderClass': 'AppleARMIODevice'},
}
STRINGS = {
    GIC: ['InterruptControllerName', 'Failed to register myself as an interrupt controller.\n'],
    AVP: ['AppleVirtualPlatformPCIE', 'fEcamMM != NULL', 'AppleVirtualPlatformPCIEMSIController',
          'vector >= _vectorBase && vector < _vectorBase + _vectorCount',
          'type & kTypeRegisterValidMask', 'parentInterruptControllerName != nullptr'],
}
# Property names whose address the PCIe driver's code loads (ADRP + ADD).
LOADED = ['device-interrupt-parent', 'msi-frame-index', 'ranges']
# Consecutive instruction words in AppleVirtualPlatform's __text, and what
# each sequence shows. Fixed for this input; the script fails if one is gone.
SEQUENCES = {
    'msi_address_is_frame_plus_0x40': (
        'add x8, x0, #0x40 ; str x8, [x19, #0xc0] (the per-vector MSI address)',
        [0x91010008, 0xf9006268]),
    'msi_typer_bit31_asserted': (
        'ldr w8, [x0, #8] ; tbz w8, #31, <assert> (MSI_TYPER at +8, bit 31 required)',
        [0xb9400808, 0x36f80468]),
    'msi_typer_fields': (
        'ubfx w2, w8, #16, #13 ; and w1, w8, #0x1fff (first vector bits 28:16, count bits 12:0)',
        [0x53107102, 0x12003101]),
    'pci_cells_3_2': (
        'ldp w8, w9, [sp, #8] ; add w8, w9, w8 ; cmp w9, #2 ; ccmp w8, #5 (#size-cells 2, #address-cells 3)',
        [0x294127e8, 0x0b080128, 0x7100093f, 0x7a450900]),
    'ranges_entry_28_bytes': (
        'cmp w0, #0x1c ; b.lo (at least one 7-cell entry)',
        [0x7100701f, 0x54000363]),
    'ranges_uses_pci_address_and_size_only': (
        'ldur x1, [x9, #4] ; ldur x2, [x9, #0x14] (PCI address cells 1-2, size cells 5-6)',
        [0xf8404121, 0xf8414122]),
}


def symbol_count(raw, base):
    for cmd, at in commands(raw, base):
        if cmd == 2:
            return struct.unpack_from('<I', raw, at + 12)[0]
    return 0


def fail(message):
    raise SystemExit('claim failed: ' + message)


def commands(raw, base):
    ncmds = struct.unpack_from('<I', raw, base + 16)[0]
    p = base + 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', raw, p)
        yield cmd, p
        p += size


def fileset(raw):
    entries = {}
    for cmd, p in commands(raw, 0):
        if cmd == LC_FILESET_ENTRY:
            _, off, name_off = struct.unpack_from('<QQI', raw, p + 8)
            name = raw[p + name_off:raw.index(b'\0', p + name_off)].decode()
            entries[name] = off
    return entries


def sections(raw, base):
    out = {}
    for cmd, p in commands(raw, base):
        if cmd != LC_SEGMENT_64:
            continue
        segname = raw[p + 8:p + 24].rstrip(b'\0').decode()
        for k in range(struct.unpack_from('<I', raw, p + 64)[0]):
            q = p + 72 + k * 80
            sect = raw[q:q + 16].rstrip(b'\0').decode()
            addr, size, foff = struct.unpack_from('<QQI', raw, q + 32)
            out[(segname, sect)] = (addr, size, foff)
    return out


def prelink_info(raw):
    """The fileset's __PRELINK_INFO plist, with Apple's ID/IDREF sharing resolved."""
    for cmd, p in commands(raw, 0):
        if cmd == LC_SEGMENT_64 and raw[p + 8:p + 24].rstrip(b'\0') == b'__PRELINK_INFO':
            _, _, fileoff, filesize = struct.unpack_from('<QQQQ', raw, p + 24)
            text = raw[fileoff:fileoff + filesize].split(b'\0', 1)[0].decode()
            break
    else:
        fail('no __PRELINK_INFO segment')
    ids = {}
    for m in re.finditer(r'<(\w+) ID="(\d+)"( size="\d+")?>([^<]*)</\1>', text):
        ids[m[2]] = (m[1], m[4])
    text = re.sub(r'<(\w+) IDREF="(\d+)"/>',
                  lambda m: '<{0}>{1}</{0}>'.format(*ids[m[2]]), text)
    text = re.sub(r' (ID|size)="\d+"', '', text)
    return plistlib.loads(text.encode())


def cstrings(raw, secs):
    addr, size, foff = secs[('__TEXT', '__cstring')]
    out, start = {}, 0
    blob = raw[foff:foff + size]
    for part in blob.split(b'\0'):
        out.setdefault(part.decode('latin1'), addr + start)
        start += len(part) + 1
    return out


def loaded_addresses(raw, secs):
    """Addresses formed by ADRP Xd then ADD Xn, Xd, #imm anywhere in __text."""
    addr, size, foff = secs[('__TEXT_EXEC', '__text')]
    pages, out = {}, set()
    for i in range(0, size, 4):
        word = struct.unpack_from('<I', raw, foff + i)[0]
        pc = addr + i
        if word & 0x9f000000 == 0x90000000:
            imm = ((word >> 29) & 3) | ((word >> 3) & 0x1ffffc)
            imm = imm - (1 << 21) if imm & (1 << 20) else imm
            pages[word & 31] = (pc & ~0xfff) + (imm << 12)
        elif word & 0xff800000 == 0x91000000:
            rn = (word >> 5) & 31
            if rn in pages:
                out.add(pages[rn] + ((word >> 10) & 0xfff))
    return out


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
    for bundle in (GIC, AVP, PCI):
        if bundle not in entries:
            fail(f'{bundle} is not in the fileset')
    bundles = {b['CFBundleIdentifier']: b for b in prelink_info(raw)['_PrelinkInfoDictionary']}
    personalities = {}
    for (bundle, name), want in PERSONALITIES.items():
        got = bundles[bundle]['IOKitPersonalities'].get(name)
        if got is None or any(got.get(k) != v for k, v in want.items()):
            fail(f'{bundle} personality {name} is not {want}')
        personalities[name] = {k: got[k] for k in want}
    strings = {}
    for bundle, wanted in STRINGS.items():
        have = cstrings(raw, sections(raw, entries[bundle]))
        missing = [s for s in wanted if s not in have]
        if missing:
            fail(f'{bundle} lacks C strings {missing}')
        strings[bundle] = sorted(s.rstrip('\n') for s in wanted)
    avp = sections(raw, entries[AVP])
    have = cstrings(raw, avp)
    loads = loaded_addresses(raw, avp)
    for name in LOADED:
        if name not in have or have[name] not in loads:
            fail(f'{AVP} code never loads the address of "{name}"')
    addr, size, foff = avp[('__TEXT_EXEC', '__text')]
    text = raw[foff:foff + size]
    contract = {}
    for name, (meaning, words) in SEQUENCES.items():
        needle = struct.pack(f'<{len(words)}I', *words)
        at = text.find(needle)
        while at >= 0 and at % 4:
            at = text.find(needle, at + 1)
        if at < 0:
            fail(f'{AVP} code lacks the sequence {name}: {meaning}')
        contract[name] = {'address': hex(addr + at), 'instructions': meaning}
    symbols = {name: symbol_count(raw, entries[name])
               for name in ('com.apple.kernel', GIC, AVP, PCI)}
    absent = {stage: [root for root in roots if root.lstrip('!') not in entries]
              for stage, roots in MACOS_CLOSURES.items()}
    closure, todo = set(), [GIC, AVP]
    while todo:
        bundle = todo.pop()
        if bundle in closure or bundle.startswith('com.apple.kpi.'):
            continue
        if bundle not in bundles:
            fail(f'dependency {bundle} is not in the fileset')
        closure.add(bundle)
        todo.extend(bundles[bundle].get('OSBundleLibraries', {}))
    evidence = {
        'schema': 'route-a-macos27-vma2-pcie-msi-evidence-v1',
        **json.loads(args.meta),
        'input': {'name': 'kernelcache.release.vma2 (decompressed)', 'bytes': len(raw),
                  'sha256': hashlib.sha256(raw).hexdigest()},
        'fileset_entries': len(entries),
        'bundles_present': [GIC, AVP, PCI],
        'personalities': personalities,
        'c_strings': strings,
        'adt_properties_loaded_by_avp_code': LOADED,
        'register_and_adt_contract': contract,
        'dependency_closure': sorted(closure),
        'symbols_kept': symbols,
        'staged_macos_roots_absent_from_vma2': absent,
        'not_executed': 'static read; no driver ran, no Apple bytes are in this record',
    }
    args.output.write_text(json.dumps(evidence, indent=2) + '\n')
    print(f'{len(entries)} fileset entries; all claims hold')


if __name__ == '__main__':
    sys.exit(main())
