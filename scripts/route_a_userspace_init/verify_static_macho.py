#!/usr/bin/env python3
"""Independent narrow verifier for this ordinary static init and its page seals.

This checks file integrity and executable metadata, not Apple trust or AMFI policy.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def verify(b, build_version=(2, 27 << 16, 27 << 16), owner='org.route-a.owner.init.11e00'):
    def u32(off):
        return struct.unpack_from('<I', b, off)[0]

    def need(ok, why):
        if not ok:
            raise ValueError(why)

    need(len(b) >= 32, 'short header')
    need((u32(0), u32(4), u32(8), u32(12)) ==
         (0xfeedfacf, 0x100000c, 0, 2), 'ordinary ARM64 executable required')
    need(u32(24) == 0x200001 and u32(28) == 0, 'unexpected Mach-O flags')
    end = 32 + u32(20)
    need(end <= len(b), 'truncated commands')
    pos = 32
    segments = {}
    commands = []
    entry = sigoff = siglen = None
    for _ in range(u32(16)):
        tag, size = u32(pos), u32(pos + 4)
        need(size >= 8 and size % 8 == 0 and pos + size <= end, 'bad load command')
        commands.append(tag)
        if tag == 0x19:
            name = b[pos + 8:pos + 24].split(b'\0')[0].decode()
            va, vs, off, fs, maxprot, prot, ns, flags = struct.unpack_from('<4Q4I', b, pos + 24)
            need(size == 72 + ns * 80 and name not in segments, 'bad segment')
            need(off + fs <= len(b) and prot == maxprot and not flags, 'segment bounds/protection')
            segments[name] = (va, vs, off, fs, prot)
        elif tag == 5:
            need(size == 288 and u32(pos + 8) == 6 and u32(pos + 12) == 68,
                 'ARM_THREAD_STATE64 contract')
            regs = struct.unpack_from('<33QII', b, pos + 16)
            need(not any(regs[:32]) and regs[33:] == (0, 0), 'unexpected initial registers')
            entry = regs[32]
        elif tag == 0x32:
            need(size == 24 and struct.unpack_from('<4I', b, pos + 8) ==
                 (*build_version, 0), 'platform and OS build version')
        elif tag == 0x1d:
            need(size == 16, 'signature command')
            sigoff, siglen = u32(pos + 8), u32(pos + 12)
        else:
            raise ValueError('unexpected command: no dyld, dylibs, encryption, fixups or LC_MAIN')
        pos += size
    need(pos == end and commands == [0x19, 0x19, 0x19, 5, 0x32, 0x1d], 'command inventory')
    need(segments['__PAGEZERO'] == (0, 0x100000000, 0, 0, 0), 'page zero')
    va, vs, off, fs, prot = segments['__TEXT']
    need(va == 0x100000000 and off == 0 and vs == fs and prot == 5, 'RX text')
    need(fs % 0x4000 == 0 and va + end <= entry < va + fs, 'entry outside RX content')
    need(entry == va + 0x4000, 'unexpected entry')
    need(segments['__LINKEDIT'] == (va + fs, 0x4000, fs, siglen, 1), 'R-only signature segment')
    need(sigoff == fs and sigoff + siglen == len(b), 'signature extent')
    blob = b[sigoff:]
    need(struct.unpack_from('>5I', blob) == (0xfade0cc0, siglen, 1, 0, 20), 'SuperBlob contract')
    cd = blob[20:]
    vals = struct.unpack_from('>9I4B4I4Q', cd)
    (magic, length, version, flags, ho, ident, special, count, limit,
     hsize, htype, platform, psize, spare2, scatter, team, spare3,
     limit64, execbase, execlimit, execflags) = vals
    need((magic, length, version, flags) == (0xfade0c02, len(cd), 0x20400, 2), 'CodeDirectory header')
    need((hsize, htype, platform, psize) == (32, 2, 0, 12), 'hash algorithm or platform claim')
    need(not any((special, spare2, scatter, team, spare3, limit64)), 'unexpected special signing data')
    need((execbase, execlimit, execflags) == (0, fs, 1), 'executable segment claims')
    need(limit == sigoff and count == (limit + 4095) // 4096, 'code coverage')
    need(ident == 88 and ident < ho and ho + 32 * count == len(cd), 'signature offsets')
    identity = cd[ident:ho]
    need(identity == owner.encode() + b'\0', 'explicit owner identity')
    for page in range(count):
        expected = cd[ho + page * 32:ho + (page + 1) * 32]
        actual = hashlib.sha256(b[page * 4096:min((page + 1) * 4096, limit)]).digest()
        need(expected == actual, 'code-page hash mismatch at page ' + str(page))
    return {'passed': True, 'entry': hex(entry), 'sealed_code_pages': count,
            'cdhash': hashlib.sha256(cd).digest()[:20].hex(),
            'code_directory_sha256': hashlib.sha256(cd).hexdigest(),
            'file_sha256': hashlib.sha256(b).hexdigest(),
            'cms_present': False, 'platform_claim': False,
            'amfi_trust_verified': False, 'guest_executed': False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('image', type=Path)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    raw = a.image.read_bytes()
    result = verify(raw)
    rejected = []
    for name, offset in [('header', 20), ('code', 0x4000), ('padding', 0x1000),
                         ('signature-hash', len(raw) - 1)]:
        corrupt = bytearray(raw)
        corrupt[offset] ^= 1
        try:
            verify(bytes(corrupt))
        except (ValueError, struct.error) as e:
            rejected.append({'case': name, 'rejected': True, 'reason': str(e)})
        else:
            raise AssertionError('Corruption accepted: ' + name)
    result['negative_integrity_checks'] = rejected
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
