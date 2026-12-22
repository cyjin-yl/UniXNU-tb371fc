#!/usr/bin/env python3
"""Wrap one relocation-free ordinary ARM64 assembler section as static Mach-O.

The output contains a genuine SHA-256 ad-hoc CodeDirectory, not a CMS identity.
No trust cache, platform flag, entitlement or kernel modification is produced.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

BASE = 0x100000000
CODE_OFFSET = 0x4000
PAGE = 0x4000
# LC_BUILD_VERSION platform, minimum OS and SDK. macOS 27.3 kills a PID 1 that names iOS
# (EXEC_EXIT_REASON_WRONG_PLATFORM), so each kernel needs its own value.
PLATFORMS = {'ios27': (2, 27 << 16, 27 << 16), 'macos27.3': (1, 27 << 16 | 3 << 8, 27 << 16 | 3 << 8)}


def aligned(n, a):
    return (n + a - 1) & -a


def text_from_object(raw):
    hdr = struct.unpack_from('<8I', raw)
    if hdr[:4] != (0xfeedfacf, 0x100000c, 0, 1):
        raise ValueError('Requires ordinary ARM64 MH_OBJECT, subtype ALL=0')
    at = 32
    section = None
    section_index = 0
    symtab = None
    for _ in range(hdr[4]):
        cmd, size = struct.unpack_from('<II', raw, at)
        if size < 8 or at + size > 32 + hdr[5]:
            raise ValueError('Invalid assembler load command')
        if cmd == 0x19:
            nsects = struct.unpack_from('<I', raw, at + 64)[0]
            if size != 72 + 80 * nsects:
                raise ValueError('Invalid assembler segment size')
            for i in range(nsects):
                v = struct.unpack_from('<16s16sQQIIIIIIII', raw, at + 72 + i * 80)
                section_index += 1
                sect, seg = (x.split(b'\0', 1)[0] for x in v[:2])
                addr, count, offset, _, reloc, nreloc = v[2:8]
                if nreloc:
                    raise ValueError('Relocations are forbidden in the payload')
                if count:
                    if sect != b'__text' or seg != b'__TEXT' or section is not None:
                        raise ValueError('Requires one nonempty __TEXT,__text section')
                    if offset + count > len(raw):
                        raise ValueError('Section exceeds object')
                    section = (section_index, addr, raw[offset:offset + count])
        elif cmd == 2:
            symtab = struct.unpack_from('<4I', raw, at + 8)
        at += size
    if at != 32 + hdr[5] or section is None or symtab is None:
        raise ValueError('Incomplete assembler object')
    syms = {}
    symoff, nsyms, stroff, strsize = symtab
    for i in range(nsyms):
        strx, kind, sec, desc, value = struct.unpack_from('<IBBHQ', raw, symoff + 16 * i)
        if strx >= strsize:
            raise ValueError('Invalid symbol name')
        end = raw.index(0, stroff + strx, stroff + strsize)
        name = raw[stroff + strx:end].decode()
        if kind & 0x0e == 0 and kind & 1:
            raise ValueError('Undefined external symbol: ' + name)
        if name in ('_route_a_init_start', '_route_a_code_end'):
            if sec != section[0] or kind & 0x0e != 0x0e:
                raise ValueError('Entry/code bound must be section-defined')
            syms[name] = value - section[1]
    if syms.get('_route_a_init_start') != 0:
        raise ValueError('Entry must begin at the payload start')
    code_size = syms['_route_a_code_end']
    if not 0 < code_size <= len(section[2]) or code_size % 4:
        raise ValueError('Invalid code boundary')
    return section[2], code_size


def segment(name, va, vmsize, fileoff, filesize, prot, sections=()):
    return struct.pack('<II16sQQQQiiII', 0x19, 72 + 80 * len(sections),
                       name.encode(), va, vmsize, fileoff, filesize,
                       prot, prot, len(sections), 0) + b''.join(sections)


def build(raw, identifier, platform='ios27'):
    payload, code_size = text_from_object(raw)
    text_size = aligned(CODE_OFFSET + len(payload), PAGE)
    identity = identifier.encode('ascii') + b'\0'
    if len(identity) > 256 or b'\0' in identity[:-1]:
        raise ValueError('Invalid explicit identity')
    count = text_size // 4096
    hash_offset = 88 + len(identity)
    cd_length = hash_offset + count * 32
    signature_length = 20 + cd_length
    section = struct.pack('<16s16sQQIIIIIIII', b'__text', b'__TEXT',
                          BASE + CODE_OFFSET, len(payload), CODE_OFFSET,
                          2, 0, 0, 0x80000400, 0, 0, 0)
    state = [0] * 33
    state[32] = BASE + CODE_OFFSET
    thread = struct.pack('<4I33QII', 5, 288, 6, 68, *state, 0, 0)
    commands = [
        segment('__PAGEZERO', 0, BASE, 0, 0, 0),
        segment('__TEXT', BASE, text_size, 0, text_size, 5, [section]),
        segment('__LINKEDIT', BASE + text_size, PAGE, text_size, signature_length, 1),
        thread,
        struct.pack('<6I', 0x32, 24, *PLATFORMS[platform], 0),
        struct.pack('<4I', 0x1d, 16, text_size, signature_length),
    ]
    loads = b''.join(commands)
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2,
                         len(commands), len(loads), 0x200001, 0)
    if len(header) + len(loads) > CODE_OFFSET:
        raise ValueError('Header overlaps code')
    prefix = (header + loads).ljust(CODE_OFFSET, b'\0') + payload
    prefix = prefix.ljust(text_size, b'\0')
    # cs_blobs.h layout through version 0x20400, with platform=0 and no TeamID.
    directory = struct.pack('>9I4B4I4Q', 0xfade0c02, cd_length, 0x20400,
                            2, hash_offset, 88, 0, count, text_size,
                            32, 2, 0, 12, 0, 0, 0, 0, 0, 0, text_size, 1)
    directory += identity
    directory += b''.join(hashlib.sha256(prefix[i:i + 4096]).digest()
                          for i in range(0, text_size, 4096))
    assert len(directory) == cd_length
    signature = struct.pack('>5I', 0xfade0cc0, signature_length, 1, 0, 20) + directory
    output = prefix + signature
    return output, {
        'format': 'ordinary ARM64 static MH_EXECUTE / LC_UNIXTHREAD',
        'entry': hex(BASE + CODE_OFFSET), 'code_bytes': code_size,
        'payload_bytes': len(payload), 'text_segment_bytes': text_size,
        'signature': 'ad-hoc SHA-256 CodeDirectory v0x20400; no CMS identity',
        'code_directory_sha256': hashlib.sha256(directory).hexdigest(),
        'cdhash': hashlib.sha256(directory).digest()[:20].hex(),
        'platform': 0, 'entitlements': [], 'trust_cache_created': False,
        'amfi_acceptance_verified': False, 'guest_executed': False,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument('object', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--identifier', default='org.route-a.owner.init.11e00')
    p.add_argument('--platform', choices=PLATFORMS, default='ios27')
    a = p.parse_args()
    if a.output.exists():
        p.error('Output exists; preserve the previous candidate')
    raw = a.object.read_bytes()
    out, report = build(raw, a.identifier, a.platform)
    a.output.write_bytes(out)
    a.output.chmod(0o755)
    report.update({'object_sha256': hashlib.sha256(raw).hexdigest(),
                   'sha256': hashlib.sha256(out).hexdigest(), 'bytes': len(out)})
    a.output.with_suffix(a.output.suffix + '.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
