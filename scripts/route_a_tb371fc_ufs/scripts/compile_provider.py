#!/usr/bin/env python3
"""Compile one real UFS IOStorage provider TU; never link or execute it."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import time

RECIPE = Path('/work/route-a-continue-20261123/kernel-build/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOKitBSDInit.cpo.json')
RECIPE_SHA = 'e32237d62467f47155bdaf9d168c040c6ba8becfc327c51f8a22e3c3d356cf6e'
ORIGINAL_SOURCE_SHA = '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd'
ORIGINAL_OBJECT_SHA = 'bf3f65ac256a8d9f89fd4e57d1026d23913d9c218c605ef60e66d17526509c35'
HEADER_COMMIT = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'
TARGET_CONDITIONALS = Path('/work/route-a-continue-20261123/kernel-build/.cache/fakeroot/usr/include/TargetConditionals.h')
TARGET_CONDITIONALS_SHA = '2dbd9a6885bd6ece5195c2f67c75e29c63bd7519cbbe8b6bcc6ebd279de118b2'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin(path, wanted=None):
    path = path.resolve(strict=True)
    value = digest(path)
    if wanted is not None and value != wanted:
        raise ValueError(f'input pin mismatch: {path}')
    return {'path': str(path), 'size': path.stat().st_size, 'sha256': value}


def beneath(path, parent):
    return path == parent or parent in path.parents


def macho_object(path):
    data = path.read_bytes()
    if len(data) < 32 or struct.unpack_from('<I', data)[0] != 0xfeedfacf:
        raise ValueError('expected little-endian Mach-O 64 object')
    _, cpu, subtype, kind, count, size, flags, _ = struct.unpack_from('<8I', data)
    if cpu != 0x100000c or kind != 1 or size > len(data) - 32:
        raise ValueError('expected ARM64 MH_OBJECT')
    cursor, symbols, sections = 32, None, []
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, cursor)
        if length < 8 or cursor + length > 32 + size:
            raise ValueError('invalid load command')
        if command == 2:
            symbols = struct.unpack_from('<4I', data, cursor + 8)
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, cursor + 64)[0]
            for i in range(nsects):
                p = cursor + 72 + i * 80
                name = data[p:p+16].split(b'\0', 1)[0].decode()
                segment = data[p+16:p+32].split(b'\0', 1)[0].decode()
                address, length_bytes = struct.unpack_from('<QQ', data, p + 32)
                sections.append({'segment': segment, 'name': name,
                                 'address': address, 'size': length_bytes})
        cursor += length
    if symbols is None:
        raise ValueError('object lacks symbol table')
    symoff, nsyms, stroff, strsize = symbols
    if symoff + 16*nsyms > len(data) or stroff + strsize > len(data):
        raise ValueError('invalid object symbol table')
    undefined, defined = [], []
    for i in range(nsyms):
        offset, typ, sect, desc, value = struct.unpack_from('<IBBHQ', data, symoff + 16*i)
        if offset >= strsize:
            raise ValueError('invalid symbol string offset')
        end = data.find(b'\0', stroff + offset, stroff + strsize)
        if end < 0:
            raise ValueError('unterminated symbol name')
        name = data[stroff + offset:end].decode()
        if not (typ & 0xe0) and typ & 1:
            if (typ & 0x0e) == 0 and value == 0:
                undefined.append(name)
            else:
                defined.append(name)
    return {'cpu_subtype': subtype, 'flags': flags, 'sections': sections,
            'undefined': sorted(set(undefined)), 'defined_external': sorted(set(defined)),
            'family_undefined': sorted({s for s in undefined if 'IOBlockStorage' in s or 'IOMedia' in s or 'IOStorage' in s}),
            'has_mod_init_func': any(s['name'] == '__mod_init_func' and s['size'] for s in sections)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    source_root = args.source_root.resolve(strict=True)
    out = args.out.resolve()
    original_recipe = pin(RECIPE, RECIPE_SHA)
    recipe = json.loads(RECIPE.read_text().strip().rstrip(','))
    original_source = Path(recipe['file']).resolve(strict=True)
    marker = Path('iokit/bsddev/IOKitBSDInit.cpp')
    if tuple(original_source.parts[-len(marker.parts):]) != marker.parts:
        raise ValueError('unexpected prepared source path')
    prepared = original_source.parents[2]
    cwd = Path(recipe['directory']).resolve(strict=True)
    original_object = (cwd / recipe['output']).resolve(strict=True)
    original_pins = [original_recipe, pin(original_source, ORIGINAL_SOURCE_SHA),
                     pin(original_object, ORIGINAL_OBJECT_SHA), pin(cwd/'meta_features.h'),
                     pin(TARGET_CONDITIONALS, TARGET_CONDITIONALS_SHA)]
    for rel in ['libkern/libkern/c++/OSMetaClass.h', 'libkern/c++/OSMetaClass.cpp',
                'libkern/c++/OSKext.cpp', 'iokit/IOKit/IOService.h',
                'iokit/IOKit/IOMemoryDescriptor.h']:
        original_pins.append(pin(prepared/rel))
    owned = [source_root/'source/route_a_tb371fc_ufs_iokit.cpp',
             source_root/'include/route_a_tb371fc_ufs_iokit.h',
             source_root/'include/route_a_tb371fc_ufs.h']
    vendor = source_root/'vendor/IOStorageFamily'
    headers = sorted(vendor.glob('*.h'))
    if not headers:
        raise ValueError('missing pinned storage headers')
    pin(vendor/'IOBlockStorageDevice.h', 'afe6609327355c84a70f764c55291d41931e47dedbfb49dc9a2b3601902cdd9c')
    pin(vendor/'IOStorage.h', '28a83281984b4ba81e1bbb2455b6e55c3881095de06c5b92c32d1b64536da123')
    owned_pins = [pin(p) for p in owned + headers]
    protected = [prepared, cwd, source_root/'source', source_root/'include',
                 source_root/'vendor', source_root/'scripts']
    if args.out.exists() or args.out.is_symlink() or out.exists() or any(beneath(out,p.resolve()) for p in protected):
        raise ValueError('output must be fresh and outside protected inputs')
    argv = list(recipe['arguments'])
    if argv.count(str(original_source)) != 1 or argv.count('-o') != 1:
        raise ValueError('ambiguous original recipe')
    # All input validation above precedes the first output directory creation.
    out.mkdir(parents=True, exist_ok=False)
    snapshot = out/'inputs'
    (snapshot/'source').mkdir(parents=True)
    (snapshot/'include/IOKit/storage').mkdir(parents=True)
    for p in owned:
        shutil.copyfile(p, snapshot/p.relative_to(source_root))
    for p in headers:
        shutil.copyfile(p, snapshot/'include/IOKit/storage'/p.name)
    shutil.copyfile(TARGET_CONDITIONALS, snapshot/'include/TargetConditionals.h')
    obj = out/'provider.o'
    argv[argv.index(str(original_source))] = str(snapshot/'source/route_a_tb371fc_ufs_iokit.cpp')
    argv[argv.index('-o')+1] = str(obj)
    # Reuse the prepared Linux build's existing TargetConditionals shim.
    # It derives public platform macros from the actual Clang target triple;
    # this file is explicitly pinned and is not claimed to be an Apple SDK.
    additions = ['-DXNU_NATIVE_TB371FC_UFS=1',
                 '-I'+str(snapshot/'include'), '-MMD', '-MF', str(out/'provider.d'),
                 '-Xclang', '-fdump-vtable-layouts', '-Xclang', '-fdump-record-layouts']
    argv.extend(additions)
    record = {'schema': 1, 'purpose': 'one target provider object; no link/stubs/guest',
              'header_commit': HEADER_COMMIT, 'original_recipe': original_recipe,
              'original_input_pins': original_pins, 'owned_source_pins': owned_pins,
              'argv': argv, 'cwd': str(cwd), 'additions': additions,
              'started': time.time(), 'passed': False}
    (out/'recipe.json').write_text(json.dumps(recipe, indent=2)+'\n')
    (out/'argv.json').write_text(json.dumps(argv, indent=2)+'\n')
    with (out/'compiler.stdout').open('wb') as stdout, (out/'compiler.stderr').open('wb') as stderr:
        process = subprocess.run(argv, cwd=cwd, stdout=stdout, stderr=stderr, timeout=180, check=False)
    record['returncode'] = process.returncode
    record['finished'] = time.time()
    record['inputs_unchanged'] = all(digest(Path(p['path'])) == p['sha256'] for p in original_pins + owned_pins)
    record['snapshot_pins'] = [pin(p) for p in sorted(snapshot.rglob('*')) if p.is_file()]
    if process.returncode == 0:
        record['object'] = pin(obj)
        record['macho'] = macho_object(obj)
        (out/'undefined.txt').write_text('\n'.join(record['macho']['undefined'])+'\n')
        (out/'family-undefined.txt').write_text('\n'.join(record['macho']['family_undefined'])+'\n')
        record['passed'] = record['inputs_unchanged'] and not record['macho']['has_mod_init_func']
    record['compiler_stdout'] = pin(out/'compiler.stdout')
    record['compiler_stderr'] = pin(out/'compiler.stderr')
    (out/'report.json').write_text(json.dumps(record, indent=2)+'\n')
    print(json.dumps({'passed': record['passed'], 'returncode': process.returncode,
                      'report': str(out/'report.json'), 'report_sha256': digest(out/'report.json'),
                      'family_undefined': record.get('macho',{}).get('family_undefined',[])}))
    if process.returncode:
        print((out/'compiler.stderr').read_text()[-20000:])
    return 0 if record['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
