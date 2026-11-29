#!/usr/bin/env python3
"""Check the emitted, relocated-call PAN windows in the two real Mach-O objects."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

BASE_SHA = 'c8dcc0ecab436cdb322d2d8ee6ac55bbe6692c8d9e8ca65e9214d6c871ff7315'
PAN_SHA = '1d00d8d20dd406ca4a39d048f09642b502944e03c96a34e9b47d28a0edafb177'
NATIVE_SHA = '8f13f53c5840d92bbdca7099a35ee434ccdb15e5694af553649e6c0677f8b81d'
CALLS = {
    '_copyin': '__bcopyin', '_copyout': '__bcopyout', '_copyinstr': '__bcopyinstr',
    '_copyin_atomic32': '__copyin_atomic32', '_copyin_atomic64': '__copyin_atomic64',
    '_copyout_atomic32': '__copyout_atomic32', '_copyout_atomic64': '__copyout_atomic64',
    '_copyin_atomic32_wait_if_equals': '__copyin_atomic32_wait_if_equals',
}
PAN_READ = 0xd5384260  # MRS Xt, PAN, excluding Rt.
PAN_ZERO = 0xd500409f  # MSR PAN, #0.
PAN_ONE = 0xd500419f   # MSR PAN, #1.
ASSERT_BRK = 0xd437ff80  # Existing XNU BRK #0xbffc assertion.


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
    for name in CALLS:
        start, index = code[name]
        section = sections[index - 1]
        end = min([a for a, s in code.values() if s == index and a > start] + [section[2] + section[3]])
        offset = section[4] + start - section[2]
        body = data[offset:offset + end - start]
        words = list(struct.unpack('<' + 'I' * (len(body) // 4), body))
        relocations = {}
        for i in range(section[7]):
            address, info = struct.unpack_from('<II', data, section[6] + 8 * i)
            address += section[2]
            if info & (1 << 27) and start <= address < end:
                relocations[(address - start) // 4] = (names[info & 0xffffff], info >> 28)
        result[name] = {'start': start, 'body': body, 'words': words, 'relocations': relocations}
    return record, result, undefined


def assert_key_definition(path):
    record = identity(path)
    if record['sha256'] != NATIVE_SHA:
        raise ValueError('linked native identity mismatch')
    data, at, definitions = path.read_bytes(), 32, []
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, at)
        if command == 2:
            symoff, nsyms, stroff, _ = struct.unpack_from('<IIII', data, at + 8)
            for i in range(nsyms):
                string_index, kind, section, _, value = struct.unpack_from('<IBBHQ', data, symoff + 16 * i)
                name = data[stroff + string_index:data.index(b'\0', stroff + string_index)].decode()
                if name == '_mach_assert_jump_key' and kind & 0x0e == 0x0e and section:
                    definitions.append({'symbol': name, 'section': section, 'address': hex(value)})
        at += size
    if len(definitions) != 1:
        raise ValueError('original native does not uniquely define the existing assertion key')
    return record, definitions[0]


def verify(base_path, pan_path, native_path):
    baseline, old, old_undefined = read_object(base_path, BASE_SHA)
    candidate, new, new_undefined = read_object(pan_path, PAN_SHA)
    records = []
    for function, callee in CALLS.items():
        previous, current = old[function], new[function]
        words, relocations = current['words'], current['relocations']
        old_pan = [word for word in previous['words'] if word & 0xffffffe0 == PAN_READ or word in (PAN_ZERO, PAN_ONE)]
        calls = [i for i, entry in relocations.items() if entry == (callee, 2)]
        if old_pan or len(calls) != 1:
            raise ValueError(f'{function}: unexpected baseline PAN or low-level call count')
        call = calls[0]
        if words[call - 1] != PAN_ZERO or words[call + 1] != PAN_ONE or words[call] & 0xfc000000 != 0x94000000:
            raise ValueError(f'{function}: PAN window does not immediately bracket the real BL')
        checks = []
        for i, word in enumerate(words):
            register = word & 31
            if word & 0xffffffe0 != PAN_READ or register == 31 or i + 1 >= len(words):
                continue
            branch = words[i + 1]
            # Original assert(PAN != 0): CBNZ Wt to the permitted access path;
            # the zero path retains the descriptor and XNU assertion BRK.
            if branch & 0xff00001f != (0x35000000 | register):
                continue
            displacement = (branch >> 5) & 0x7ffff
            if displacement & 0x40000:
                displacement -= 0x80000
            target = i + 1 + displacement
            tail = words[i + 2:i + 8]
            desc = any(entry[0] == '_user_access_enable.__desc'
                       for j, entry in relocations.items() if i + 2 <= j < i + 8)
            if not (0 <= target <= call - 1 and ASSERT_BRK in tail and desc):
                continue
            checks.append({'read': hex(current['start'] + i * 4),
                'nonzero_branch': hex(current['start'] + (i + 1) * 4),
                'nonzero_target': hex(current['start'] + target * 4),
                'failure_brk': hex(current['start'] + (i + 2 + tail.index(ASSERT_BRK)) * 4)})
        if len(checks) != 1 or words.count(PAN_ZERO) != 1 or words.count(PAN_ONE) != 1:
            raise ValueError(f'{function}: original entry assert or unique restoration is missing')
        records.append({'function': function, 'callee': callee, 'passed': True,
            'baseline_size': len(previous['body']), 'candidate_size': len(current['body']),
            'candidate_function_sha256': hashlib.sha256(current['body']).hexdigest(),
            'baseline_pan_operations': len(old_pan), 'entry_assert': checks[0],
            'pan_zero': hex(current['start'] + (call - 1) * 4),
            'call': hex(current['start'] + call * 4),
            'pan_one': hex(current['start'] + (call + 1) * 4),
            'normal_and_errno_returns_restore_pan_before_result_handling': True})
    # Enabling the real assert adds its normal jump-label metadata reference.
    # It must resolve to the already linked native definition, not a new stub.
    added, removed = new_undefined - old_undefined, old_undefined - new_undefined
    if added != {'_mach_assert_jump_key'} or removed:
        raise ValueError('unexpected change to undefined import requirements')
    native, assertion_key = assert_key_definition(native_path)
    return {'schema': 'route-a-copyio-native-pan-object-gates-v1', 'passed': True,
        'baseline': baseline, 'candidate': candidate, 'ordinary_arm64_abi': True,
        'original_undefined_imports_retained': True,
        'added_imports': sorted(added), 'added_assertion_key_definition': assertion_key,
        'original_native': native, 'functions': records,
        'guest_executed': False, 'kernel_linked': False,
        'scope': 'real object instructions and branch relocations; no runtime success claim'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.baseline, args.candidate, args.native)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'passed': result['passed'], 'functions': len(result['functions']),
        'report': identity(args.output)}, indent=2))


if __name__ == '__main__':
    main()
