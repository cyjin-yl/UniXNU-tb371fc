#!/usr/bin/env python3
"""Check, from the macOS 27.3 arm64e dyld shared cache, how SkyLight reacts
to a system with no Metal device.

Reads only files the caller fetched from the official 26C5035r IPSW:
dyld_shared_cache_arm64e, its .01, .02, .25.dylddata subcaches and its .map
file. Nothing is executed, and no Apple bytes are written: the output is
addresses, instruction words, strings and hashes. Every claim below is
re-derived from the input, and the script fails if one does not hold.

The claims (see docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md):
  1. A once-only SkyLight function asks Metal for its devices with an
     observer. If none exists it logs "Metal device initially absent." and
     waits 30 s; if none appears it logs "No suitable Metal devices present
     after %llu seconds." and calls abort(). Otherwise it sets a flag byte.
  2. That flag is stored nowhere else, so after the once-only function it
     is always 1 (or the process has aborted).
  3. The software-compositor flag is set only when that byte is 0.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

CACHE_BASE = 0x180000000
FILES = ('dyld_shared_cache_arm64e', 'dyld_shared_cache_arm64e.01',
         'dyld_shared_cache_arm64e.02', 'dyld_shared_cache_arm64e.25.dylddata',
         'dyld_shared_cache_arm64e.map')
SKYLIGHT = '/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight'
METAL = '/System/Library/Frameworks/Metal.framework/Versions/A/Metal'
LIBC = '/usr/lib/system/libsystem_c.dylib'
PACIBSP = 0xd503237f


class Cache:
    def __init__(self, directory):
        self.parts = []
        self.hashes = {}
        for name in FILES:
            raw = (directory / name).read_bytes()
            self.hashes[name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
            if name.endswith('.map'):
                self.map_text = raw.decode()
                continue
            off, count = struct.unpack_from('<II', raw, 0x10)
            for i in range(count):
                addr, size, foff, _, _ = struct.unpack_from('<QQQII', raw, off + i * 32)
                self.parts.append((addr, size, foff, raw))
        self.text = {}
        current = None
        for line in self.map_text.splitlines():
            if line.startswith('/'):
                current = line.strip()
            m = re.match(r'\s+__TEXT 0x([0-9A-F]+) -> 0x([0-9A-F]+)', line)
            if m and current:
                self.text[current] = (int(m[1], 16), int(m[2], 16))
            m = re.match(r'\s+__AUTH_CONST 0x([0-9A-F]+) -> 0x([0-9A-F]+)', line)
            if m and current == SKYLIGHT:
                self.auth_const = (int(m[1], 16), int(m[2], 16))

    def read(self, va, size):
        for addr, length, foff, raw in self.parts:
            if addr <= va and va + size <= addr + length:
                return raw[foff + va - addr:foff + va - addr + size]
        raise ValueError(f'address {va:#x} is not in the fetched subcaches')

    def word(self, va):
        return struct.unpack('<I', self.read(va, 4))[0]

    def quad(self, va):
        return struct.unpack('<Q', self.read(va, 8))[0]

    def cstring(self, va):
        out = b''
        while True:
            c = self.read(va + len(out), 1)
            if c == b'\0':
                return out.decode()
            out += c

    def owner(self, va):
        for name, (lo, hi) in self.text.items():
            if lo <= va < hi:
                return name
        return None


def adrp_page(va, w):
    if (w & 0x9f000000) != 0x90000000:
        return None
    imm = ((w >> 29) & 3) | (((w >> 5) & 0x7ffff) << 2)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (va & ~0xfff) + (imm << 12)


def branch_target(va, w):
    """Target of B/BL, with True for BL."""
    if (w & 0x7c000000) != 0x14000000:
        return None
    imm = w & 0x3ffffff
    if imm & (1 << 25):
        imm -= 1 << 26
    return va + imm * 4, bool(w >> 31)


def require(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def scan(cache, lo, hi):
    """Yield (va, word) over a text range."""
    blob = cache.read(lo, hi - lo)
    for off in range(0, len(blob) - 3, 4):
        yield lo + off, struct.unpack_from('<I', blob, off)[0]


def address_refs(cache, lo, hi):
    """adrp+add pairs within SkyLight: {target: [site]}."""
    refs = {}
    words = dict(scan(cache, lo, hi))
    for va, w in words.items():
        page = adrp_page(va, w)
        if page is None:
            continue
        rd = w & 31
        for k in range(1, 8):
            w2 = words.get(va + 4 * k)
            if w2 is None:
                break
            if (w2 & 0xffc00000) == 0x91000000 and ((w2 >> 5) & 31) == rd:
                refs.setdefault(page + ((w2 >> 10) & 0xfff), []).append(va)
                break
    return words, refs


def byte_accesses(words, target):
    """adrp xN, page then ldrb/strb [xN, #off] to the byte at target."""
    found = []
    for va, w in words.items():
        page = adrp_page(va, w)
        if page != (target & ~0xfff):
            continue
        rd = w & 31
        for k in range(1, 6):
            w2 = words.get(va + 4 * k)
            if w2 is None:
                break
            if ((w2 >> 5) & 31) == rd and (w2 & 0xffc00000) in (0x39400000, 0x39000000) \
                    and page + ((w2 >> 10) & 0xfff) == target:
                found.append(('ldrb' if (w2 & 0xffc00000) == 0x39400000 else 'strb', va + 4 * k))
    return sorted(set(found), key=lambda x: x[1])


def function_start(words, va):
    while va in words and words[va] != PACIBSP:
        va -= 4
    require(va in words, 'function start not found')
    return va


def stub_target(cache, stub):
    """adrp x17; add x17; ldr x16, [x17]; braa x16, x17 -> resolved target."""
    w0, w1, w2, w3 = (cache.word(stub + 4 * i) for i in range(4))
    require(adrp_page(stub, w0) is not None and (w0 & 31) == 17, f'{stub:#x} is not an auth stub')
    require((w1 & 0xffc00000) == 0x91000000 and w2 == 0xf9400230 and w3 == 0xd71f0a11,
            f'{stub:#x} is not adrp/add/ldr/braa')
    got = adrp_page(stub, w0) + ((w1 >> 10) & 0xfff)
    raw = cache.quad(got)
    return CACHE_BASE + (raw & 0x3ffffffff)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache-dir', required=True, type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    cache = Cache(args.cache_dir)
    lo, hi = cache.text[SKYLIGHT]
    words, refs = address_refs(cache, lo, hi)

    strings = {}
    for text in ('Metal device initially absent.',
                 'No suitable Metal devices present after %llu seconds.',
                 'Software compositor activated.',
                 'The system reports NO metal devices.',
                 'TODO: software compositor support.',
                 'We do not support zoom and software compositor (yet).'):
        blob = cache.read(lo, hi - lo)
        hits = [lo + m.start() for m in re.finditer(re.escape(text.encode()) + b'\0', blob)]
        require(len(hits) == 1, f'{text!r} not unique in SkyLight')
        strings[text] = {'address': hex(hits[0]), 'code_refs': [hex(v) for v in refs.get(hits[0], [])]}
        require(refs.get(hits[0]), f'{text!r} has no code reference')

    absent = int(strings['Metal device initially absent.']['code_refs'][0], 16)
    wait_fn = function_start(words, absent)
    timeout_ref = int(strings['No suitable Metal devices present after %llu seconds.']['code_refs'][0], 16)
    require(function_start(words, timeout_ref) == wait_fn, 'timeout message is outside the wait function')

    # Calls made by the wait function, in order, up to the next function.
    calls = []
    va = wait_fn + 4
    while words.get(va) not in (None, PACIBSP):
        t = branch_target(va, words[va])
        if t and t[1] and not lo <= t[0] < hi:
            try:
                target = stub_target(cache, t[0])
            except (SystemExit, ValueError):
                target = None
            calls.append((va, t[0], target, cache.owner(target) if target else None))
        va += 4
    require(any(o == METAL for _, _, _, o in calls), 'no call into Metal.framework')
    def crash_strings(target):
        """Strings libsystem_c's entry addresses in its first instructions."""
        found = []
        for v in range(target, target + 0x20, 4):
            page = adrp_page(v, cache.word(v))
            if page is not None and (cache.word(v + 4) & 0xffc00000) == 0x91000000:
                found.append(cache.cstring(page + ((cache.word(v + 4) >> 10) & 0xfff)))
        return found
    # libsystem_c's abort() records the address of "abort() called" as its crash message.
    aborts = [c for c in calls if c[0] > timeout_ref and c[3] == LIBC
              and 'abort() called' in crash_strings(c[2])]
    require(len(aborts) == 1, 'expected one abort() call after the timeout message')

    # The flag byte set when a device exists, and the 30 s wait constant.
    stores = []
    va = wait_fn
    while words.get(va + 4) not in (None, PACIBSP):
        va += 4
        w = words[va]
        if (w & 0xffc00000) == 0x39000000:
            prev = [words[va - 4 * k] for k in range(1, 3)]
            page = adrp_page(va - 4, prev[0])
            if page is not None and prev[1] == 0x52800028:  # mov w8, #1
                stores.append(page + ((w >> 10) & 0xfff))
    require(len(stores) == 1, 'expected one flag store in the wait function')
    device_flag = stores[0]
    flag_accesses = byte_accesses(words, device_flag)
    flag_stores = [hex(v) for kind, v in flag_accesses if kind == 'strb']
    require(len(flag_stores) == 1, 'the device flag is stored elsewhere too')
    wait_ns = None
    for v in range(wait_fn, timeout_ref, 4):
        w0, w1, w2 = words[v], words.get(v + 4), words.get(v + 8)
        if (w0 & 0xffe0001f) == 0xd2800001 and (w1 & 0xffe0001f) == 0xf2a00001 and (w2 & 0xffe0001f) == 0xf2c00001:
            wait_ns = ((w0 >> 5) & 0xffff) | (((w1 >> 5) & 0xffff) << 16) | (((w2 >> 5) & 0xffff) << 32)
    require(wait_ns == 30_000_000_000, 'the wait is not 30 s')

    # The once-only block whose invoke is the wait function.
    a_lo, a_hi = cache.auth_const
    blocks = [hex(va) for va in range(a_lo, a_hi - 24, 8)
              if CACHE_BASE + (cache.quad(va + 16) & 0x3ffffffff) == wait_fn and cache.quad(va + 16) >> 63]
    require(blocks, 'no block literal invokes the wait function')

    # The software-compositor flag: set to 1 only where the device flag reads 0.
    activate = function_start(words, int(strings['Software compositor activated.']['code_refs'][0], 16))
    setters = []
    for kind, v in flag_accesses:
        if kind != 'ldrb':
            continue
        w_test = words[v + 4]
        if (w_test & 0x7f000000) == 0x37000000 and ((w_test >> 19) & 0x1f) == 0:  # tbnz w, #0
            if words[v + 8] == 0x52800028 and adrp_page(v + 12, words[v + 12]) is not None \
                    and (words[v + 16] & 0xffc00000) == 0x39000000:
                setters.append((v, adrp_page(v + 12, words[v + 12]) + ((words[v + 16] >> 10) & 0xfff)))
    require(len(setters) == 1, 'expected one software-compositor flag setter')
    soft_flag = setters[0][1]
    soft_stores = [hex(v) for kind, v in byte_accesses(words, soft_flag) if kind == 'strb']
    require(len(soft_stores) == 1, 'the software-compositor flag is stored elsewhere too')
    activators = [hex(v) for v, w in words.items()
                  if (t := branch_target(v, w)) and t[0] == activate]

    result = {
        'schema': 'route-a-skylight-metal-gate-v1',
        'target': {'version': '27.3', 'build': '26C5035r', 'product': 'Mac17,11', 'arch': 'arm64e'},
        'inputs': cache.hashes,
        'skylight_text': [hex(lo), hex(hi)],
        'strings': strings,
        'metal_wait': {
            'function': hex(wait_fn),
            'once_block_literals': blocks,
            'wait_ns': wait_ns,
            'calls': [{'site': hex(s), 'stub': hex(st), 'target': hex(t) if t else None, 'image': o}
                      for s, st, t, o in calls],
            'abort_call_site': hex(aborts[0][0]),
            'device_flag': hex(device_flag),
            'device_flag_stores': flag_stores,
        },
        'software_compositor': {
            'flag': hex(soft_flag),
            'flag_stores': soft_stores,
            'set_only_when_device_flag_is_zero_at': hex(setters[0][0]),
            'activation_function': hex(activate),
            'activation_callers': activators,
        },
        'conclusion': ('With no Metal device, SkyLight waits 30 s and calls abort(); the device flag is '
                       'stored only by that once-only function, so the startup software-compositor path, '
                       'which needs the flag to be 0, is not reached. Static reading only: no process ran.'),
    }
    text = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(text)
    sys.stdout.write(text)


if __name__ == '__main__':
    main()
