#!/usr/bin/env python3
"""Build only libLTO's two C API objects from the retained LLVM build.

All LLVM static archives must already exist. No Ninja default target, installed
toolchain, or retained object is changed. Run under the existing heavy-job lease.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import time

LLVM_COMMIT = '58c46bae21181fb4240cf964461bea738d96d50e'


def file_hash(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--llvm-source', required=True, type=Path)
    parser.add_argument('--llvm-build', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    options = parser.parse_args()
    source, build, output = (getattr(options, name).resolve()
                             for name in ('llvm_source', 'llvm_build', 'output'))
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
    if commit != LLVM_COMMIT:
        raise SystemExit('the retained LLVM source must match the authenticated-null compiler pin')
    entries = json.loads((build / 'compile_commands.json').read_bytes())
    selected = [e for e in entries if Path(e['file']) in
                (source / 'llvm/tools/lto/lto.cpp', source / 'llvm/tools/lto/LTODisassembler.cpp')]
    if len(selected) != 2:
        raise SystemExit('the existing build must contain the two libLTO compile commands')
    lines = (build / 'build.ninja').read_text().splitlines()
    index = next(i for i, line in enumerate(lines)
                 if line.startswith('build lib/libLTO.so.24.0git:'))
    properties = {}
    for line in lines[index + 1:]:
        if not line.startswith('  '):
            break
        key, value = line.strip().split(' = ', 1)
        properties[key] = value
    libraries = [a for a in shlex.split(properties['LINK_LIBRARIES'])
                 if not a.startswith('-Wl,-rpath,')]
    archives = [Path(a) if Path(a).is_absolute() else build / a
                for a in libraries if a.endswith('.a')]
    if not archives or not all(p.is_file() for p in archives):
        raise SystemExit('LLVM archives are missing; this command never starts a full LLVM rebuild')
    exports = source / 'llvm/tools/lto/lto.exports'
    inputs = {str(p): file_hash(p) for p in set(archives)}
    for path in [*(Path(e['file']) for e in selected), exports,
                 build / 'compile_commands.json', build / 'build.ninja']:
        inputs[str(path)] = file_hash(path)
    for entry in selected:
        argv = shlex.split(entry['command'])
        if '-include-pch' in argv:
            index = argv.index('-include-pch')
            if index > 0 and argv[index - 1] == '-Xclang':
                if argv[index + 1] != '-Xclang':
                    raise SystemExit('unexpected wrapped PCH command; refuse to bind the wrong input')
                pch = Path(argv[index + 2])
            else:
                pch = Path(argv[index + 1])
            if not pch.is_absolute():
                pch = Path(entry['directory']) / pch
            inputs[str(pch)] = file_hash(pch)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    records = []

    def run(argv, name):
        started = time.time()
        with (output / name).open('w') as log:
            result = subprocess.run(argv, cwd=build, stdout=log, stderr=subprocess.STDOUT)
        records.append(dict(argv=argv, exit=result.returncode,
                            elapsed=time.time() - started, log=name))
        (output / 'progress.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, result.returncode, flush=True)
        if result.returncode:
            raise SystemExit(f'libLTO build failed; see {output / name}')

    objects = []
    for entry in selected:
        argv = shlex.split(entry['command'])
        obj = output / (Path(entry['file']).name + '.o')
        argv[argv.index('-o') + 1] = str(obj)
        run(argv, Path(entry['file']).name + '.log')
        objects.append(str(obj))
    version = output / 'LTO.exports'
    export_lines = ['    ' + line.rstrip() for line in exports.read_text().splitlines()]
    export_lines.append('  local: *;')
    version.write_text('LLVM_24.0 {\n' + ('  global:\n' if len(export_lines) > 1 else '')
                       + ';\n'.join(export_lines) + '\n};\n')
    flags = shlex.split(properties['LINK_FLAGS'])
    for index, flag in enumerate(flags):
        if flag.startswith('-Wl,--version-script,'):
            flags[index] = '-Wl,--version-script,' + str(version)
        if flag.startswith('--dependency-file='):
            flags[index] = '--dependency-file=' + str(output / 'link.d')
    library_args = [str(build / a) if a.startswith('lib/') else a for a in libraries]
    lib = output / 'libLTO.so.24.0git'
    run([shlex.split(selected[0]['command'])[0],
         *shlex.split(properties['LANGUAGE_COMPILE_FLAGS']), *flags,
         '-shared', '-Wl,-soname,libLTO.so.24.0git', '-o', str(lib),
         *objects, *library_args], 'link.log')
    (output / 'libLTO.so').symlink_to(lib.name)
    handle = ctypes.CDLL(str(lib))
    handle.lto_get_version.restype = ctypes.c_char_p
    unchanged = all(file_hash(path) == digest for path, digest in inputs.items())
    result = dict(status='passed' if unchanged else 'inputs-changed', lib=str(lib),
                  sha256=file_hash(lib), size=lib.stat().st_size,
                  lto_version=handle.lto_get_version().decode(),
                  lto_api_version=handle.lto_api_version(), inputs_unchanged=unchanged,
                  llvm_commit=commit, commands=records)
    (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'commands'}), flush=True)
    if not unchanged:
        raise SystemExit('retained LLVM inputs changed during the isolated build')


if __name__ == '__main__':
    main()
