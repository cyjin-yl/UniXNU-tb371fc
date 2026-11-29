#!/usr/bin/env python3
"""Enable LTO in a private copy of the retained cctools ld64 source.

This configures and builds ld64 with its existing helpers, using the real LLVM
C headers and shared library. It does not install over the retained toolchain.
Run under the established container's heavy-job lease.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

CCTOOLS_COMMIT = '3e694ee7393af2a4ce8bd6e7dae28fe37450aa87'
LLVM_COMMIT = '58c46bae21181fb4240cf964461bea738d96d50e'


def file_hash(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'llvm-source', 'llvm-build', 'liblto', 'libdispatch', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--host-clang', type=Path, default=Path('/usr/lib/llvm-19/bin/clang'))
    parser.add_argument('--host-clangxx', type=Path, default=Path('/usr/lib/llvm-19/bin/clang++'))
    options = parser.parse_args()
    for name, value in vars(options).items():
        if isinstance(value, Path):
            setattr(options, name, value.resolve())
    original, output = options.source, options.output
    identity = dict(cctools_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=original, text=True).strip(),
        liblto=dict(path=str(options.liblto), sha256=file_hash(options.liblto)))
    llvm_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                         cwd=options.llvm_source, text=True).strip()
    if identity['cctools_commit'] != CCTOOLS_COMMIT or llvm_commit != LLVM_COMMIT:
        raise SystemExit('the retained cctools and LLVM sources must match the recorded pins')
    identity['llvm_commit'] = llvm_commit
    output.mkdir(parents=True, exist_ok=False)
    source = output / 'source'
    ignore = shutil.ignore_patterns('.git', '.deps', '.libs', 'autom4te.cache',
                                    'Makefile', 'config.status', 'config.log', 'libtool',
                                    '*.o', '*.lo', '*.la', '*.a', '*.d', '*.Po', '*.Plo')
    shutil.copytree(original, source, symlinks=True, ignore=ignore)
    manifest = {str(p.relative_to(source)): file_hash(p)
                for p in source.rglob('*') if p.is_file()}
    (output / 'source-before-configure.json').write_text(json.dumps(manifest, indent=2) + '\n')
    include = output / 'llvm-include'
    headers = [(name, options.llvm_source / 'llvm/include' / name)
               for name in ('llvm-c/lto.h', 'llvm-c/ExternC.h', 'llvm-c/Visibility.h')]
    headers.append(('llvm/Config/llvm-config.h',
                    options.llvm_build / 'include/llvm/Config/llvm-config.h'))
    identity['llvm_headers'] = {}
    for relative, path in headers:
        destination = include / relative
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(path, destination)
        identity['llvm_headers'][relative] = dict(path=str(path), sha256=file_hash(path))
    # cctools asks llvm-config for exactly these two paths, then AC_CHECK_LIB
    # links against the actual lto_get_version symbol. Unsupported queries fail.
    adapter = output / 'llvm-config-lto-view'
    locations = {'--includedir': str(include), '--libdir': str(options.liblto.parent)}
    adapter.write_text('#!/usr/bin/python3\nimport sys\nlocations=' + repr(locations)
                       + '\nif len(sys.argv)!=2 or sys.argv[1] not in locations: raise SystemExit(2)'
                       + '\nprint(locations[sys.argv[1]])\n')
    adapter.chmod(0o755)
    identity['adapter'] = dict(path=str(adapter), sha256=file_hash(adapter))
    (output / 'inputs.json').write_text(json.dumps(identity, indent=2) + '\n')
    env = dict(os.environ, CC=str(options.host_clang), CXX=str(options.host_clangxx),
               LIBLTO=str(options.liblto))
    records = []

    def run(argv, name):
        started = time.time()
        with (output / name).open('w') as log:
            result = subprocess.run(argv, cwd=source, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
        records.append(dict(argv=argv, exit=result.returncode,
                            elapsed=time.time() - started, log=name))
        (output / 'progress.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, result.returncode, flush=True)
        if result.returncode:
            raise SystemExit(f'ld64 build failed; see {output / name}')

    run(['./configure', '--prefix=' + str(output / 'install'), '--target=arm64-apple-darwin',
         '--program-prefix=', '--enable-lto-support', '--with-llvm-config=' + str(adapter),
         '--with-libdispatch=' + str(options.libdispatch),
         '--with-libblocksruntime=' + str(options.libdispatch)], 'configure.log')
    if 'LTO_DEF = -DLTO_SUPPORT' not in (source / 'ld64/src/ld/Makefile').read_text():
        raise SystemExit('configure did not enable LTO; inspect its actual library/header checks')
    run(['make', '-C', str(source / 'ld64/src'), '-j1'], 'build.log')
    candidates = [source / 'ld64/src/ld/.libs/ld', source / 'ld64/src/ld/ld']
    binary = next(p for p in candidates if p.is_file() and p.read_bytes()[:4] == b'\x7fELF')
    bindir = output / 'bin'
    bindir.mkdir()
    ld = bindir / 'ld'
    shutil.copyfile(binary, ld)
    ld.chmod(0o755)
    run([str(ld), '-v'], 'ld-version.log')
    if b'LIBLTO' not in ld.read_bytes():
        raise SystemExit('new ld64 lacks its LTO library-loading path')
    unchanged = all(file_hash(original / relative) == digest
                    for relative, digest in manifest.items())
    unchanged = unchanged and file_hash(options.liblto) == identity['liblto']['sha256']
    result = dict(status='passed' if unchanged else 'inputs-changed', linker=str(ld),
                  sha256=file_hash(ld), size=ld.stat().st_size, inputs_unchanged=unchanged,
                  liblto_sha256=file_hash(options.liblto), cctools_commit=identity['cctools_commit'],
                  source_patch='none: configure enables LTO in the private copy',
                  finished=time.time(), commands=records)
    (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'commands'}), flush=True)
    if not unchanged:
        raise SystemExit('retained cctools or libLTO inputs changed during the isolated build')


if __name__ == '__main__':
    main()
