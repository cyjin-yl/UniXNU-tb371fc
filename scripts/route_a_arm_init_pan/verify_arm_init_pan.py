#!/usr/bin/env python3
"""Verify the three existing PAN initialization sites in real ARM64 objects."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

BASE_SHA = '005710ec4cf797459a3b7e57dadfb4ab78d72843268c4b1c68cf28bebca911ba'
PAN_SHA = '1c18ae98e1d8331eb954147a1b0e45eeb7396ebec40abff8d7e34468eede6bbd'
NATIVE_SHA = '229d645c81252c03f49756e23c86f8aeb604bcff87d609920b57075c67beb09f'
FUNCTIONS = ('_arm_init', '_arm_init_cpu', '_arm_init_idle_cpu')
PAN_ZERO, PAN_ONE = 0xd500409f, 0xd500419f


def identity(path):
    data = path.read_bytes()
    return {'path': str(path), 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def read_object(path, expected):
    record = identity(path)
    if record['sha256'] != expected:
        raise ValueError(f'object identity mismatch: {path}')
    data = path.read_bytes()
    if struct.unpack_from('<IiiI', data) != (0xfeedfacf, 0x100000c, 0, 1):
        raise ValueError('expected ordinary ARM64 Mach-O object')
    sections, symtab, at = [], None, 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, at)
        if command == 0x19:
            for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                sections.append(struct.unpack_from('<16s16sQQIIIIIIII', data, at + 72 + 80 * i))
        elif command == 2:
            symtab = struct.unpack_from('<IIII', data, at + 8)
        at += size
    if symtab is None:
        raise ValueError('missing symbol table')
    names, code, undefined = [], {}, set()
    symoff, nsyms, stroff, _ = symtab
    for i in range(nsyms):
        string_index, kind, section, _, value = struct.unpack_from('<IBBHQ', data, symoff + 16 * i)
        name = data[stroff + string_index:data.index(b'\0', stroff + string_index)].decode()
        names.append(name)
        if kind & 0x0e == 0 and kind & 1:
            undefined.add(name)
        if kind & 0x0e == 0x0e and section and sections[section - 1][0].rstrip(b'\0') == b'__text':
            code[name] = value, section
    result = {}
    for name in FUNCTIONS:
        start, index = code[name]
        section = sections[index - 1]
        end = min([a for a, s in code.values() if s == index and a > start] + [section[2] + section[3]])
        offset = section[4] + start - section[2]
        body = data[offset:offset + end - start]
        words = list(struct.unpack('<' + 'I' * (len(body) // 4), body))
        calls = {}
        for i in range(section[7]):
            address, info = struct.unpack_from('<II', data, section[6] + 8 * i)
            address += section[2]
            if info & (1 << 27) and info >> 28 == 2 and start <= address < end:
                calls[(address - start) // 4] = names[info & 0xffffff]
        result[name] = {'start': start, 'body': body, 'words': words, 'calls': calls}
    return record, result, undefined


def verify(base_path, pan_path, native_path):
    native = identity(native_path)
    if native['sha256'] != NATIVE_SHA:
        raise ValueError('baseline native must be the qualified copyio integration')
    baseline, old, old_imports = read_object(base_path, BASE_SHA)
    candidate, new, new_imports = read_object(pan_path, PAN_SHA)
    if old_imports != new_imports:
        raise ValueError('initialization increment changes undefined imports')
    records = []
    for name in FUNCTIONS:
        previous, current = old[name], new[name]
        before = [w for w in previous['words'] if w in (PAN_ZERO, PAN_ONE)]
        after = [(i, w) for i, w in enumerate(current['words']) if w in (PAN_ZERO, PAN_ONE)]
        if before or len(after) != 1 or after[0][1] != PAN_ONE:
            raise ValueError(f'{name}: expected one real PAN=1 initialization and no PAN=0')
        index = after[0][0]
        # The boot path must initialize PAN before handing control to normal
        # machine startup. Secondary/idle source ordering is recorded by the
        # exact source pin and the complete saved disassembly.
        startup = [i for i, callee in current['calls'].items() if callee == '_machine_startup']
        if name == '_arm_init' and (len(startup) != 1 or index >= startup[0]):
            raise ValueError('boot PAN initialization does not precede real machine_startup')
        records.append({'function': name, 'passed': True,
            'baseline_pan_writes': len(before), 'candidate_pan_writes': len(after),
            'pan_one': hex(current['start'] + index * 4),
            'candidate_size': len(current['body']),
            'candidate_function_sha256': hashlib.sha256(current['body']).hexdigest(),
            'calls_after_pan': [{'symbol': callee, 'address': hex(current['start'] + i * 4)}
                               for i, callee in sorted(current['calls'].items()) if i > index]})
    return {'schema': 'route-a-arm-init-native-pan-object-gates-v1', 'passed': True,
        'baseline': baseline, 'candidate': candidate, 'baseline_native': native,
        'ordinary_arm64_abi': True, 'undefined_imports_equal': True,
        'functions': records, 'guest_executed': False, 'kernel_linked': False,
        'scope': 'three actual PAN=1 writes in the unchanged initialization implementation; runtime remains separate'}


def main():
    parser = argparse.ArgumentParser()
    for option in ('baseline', 'candidate', 'native', 'output'):
        parser.add_argument('--' + option, required=True, type=Path)
    args = parser.parse_args()
    result = verify(args.baseline, args.candidate, args.native)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'passed': True, 'functions': len(result['functions']),
                      'report': identity(args.output)}, indent=2))


if __name__ == '__main__':
    main()
