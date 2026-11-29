#!/usr/bin/env python3
"""Compile only this owned RTC TU using the linked native IORTC recipe."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


RECIPE_PATH = Path('/work/route-a-continue-20261123/kernel-build/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IORTC.cpo.json')
RECIPE_SHA256 = '00d2c3037d2737d086a19f34199f50d1fc8425beb70e2ad5b69833180f03ed3f'
SOURCE_SHA256 = '47993b6dfc03847d46f4b23cf8b919cc885cb21153ea14040e88473928ab12e5'


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def read_pinned(path, expected):
    data = path.read_bytes()
    record = {'path': str(path), 'bytes': len(data),
              'sha256': hashlib.sha256(data).hexdigest()}
    if record['sha256'] != expected:
        raise ValueError(f'input SHA-256 mismatch: {path}')
    return data, record


def prepare_compile(root, requested_output, recipe_path):
    """Read fixed inputs and plan an isolated compile without creating files."""
    root = Path(root).resolve()
    recipe_path = Path(recipe_path).resolve()
    recipe_bytes, recipe_identity = read_pinned(recipe_path, RECIPE_SHA256)
    source = (root / 'source/route_a_qemu_rtc.cpp').resolve()
    _, source_identity = read_pinned(source, SOURCE_SHA256)
    recipe = json.loads(recipe_bytes.decode().rstrip().rstrip(','))
    original_source = Path(recipe['file']).resolve()
    if original_source.parts[-3:] != ('iokit', 'Kernel', 'IORTC.cpp'):
        raise ValueError('recipe does not identify the prepared IORTC source')
    prepared_root = original_source.parents[2]
    argv = recipe['arguments'][:]
    if argv.count(recipe['file']) != 1 or argv.count('-o') != 1:
        raise ValueError('recipe must have one source and one object output')
    if set(argv).intersection({'-MD', '-MMD', '-MF', '-MJ', '-save-temps',
                               '-ftime-trace', '-serialize-diagnostics'}):
        raise ValueError('recipe requests an additional compiler output')
    original = (Path(recipe['directory']) / argv[argv.index('-o') + 1]).resolve()
    protected = {prepared_root, root, source.parent,
                 recipe_path.parent, original.parent}
    # A worktree's .git is a file; both that and a normal repository directory
    # protect the entire enclosing source checkout, not only this package.
    for start in (root, source.parent):
        for parent in (start, *start.parents):
            if (parent / '.git').exists() or (parent / '.git').is_symlink():
                protected.add(parent)
    requested = Path(os.path.abspath(requested_output))
    if requested.exists() or requested.is_symlink():
        raise ValueError(f'output already exists: {requested}')
    output = requested.resolve()
    if output.exists() or output.is_symlink():
        raise ValueError(f'output already exists: {output}')
    for boundary in protected:
        if requested.is_relative_to(boundary) or output.is_relative_to(boundary):
            raise ValueError(f'output is inside protected input tree: {boundary}')
    for parent in requested.parents:
        if parent.is_symlink() and not parent.exists():
            raise ValueError(f'output has a dangling symlink parent: {parent}')
    argv[argv.index(recipe['file'])] = str(source)
    argv[argv.index('-o') + 1] = str(output / 'route_a_qemu_rtc.o')
    # Preserve the successful target04 recipe: only source/output locations and
    # this existing opt-in define differ from the pinned IORTC command.
    argv.insert(1, '-DXNU_ROUTE_A_QEMU_RTC=1')
    return {'output': output, 'original': original, 'argv': argv,
            'cwd': recipe['directory'], 'source': source_identity,
            'recipe': recipe_identity, 'prepared_root': str(prepared_root),
            'protected_output_roots': sorted(str(p) for p in protected)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    plan = prepare_compile(root, args.output, RECIPE_PATH)
    output, original, argv = plan['output'], plan['original'], plan['argv']
    # The backend uses IOKit's declared descriptor/map API; no extra private
    # compilation domain or security configuration is required.
    report = {'schema': 'route-a-qemu-rtc-target-compile-v1', 'started': time.time(),
        'status': 'running', 'guest_executed': False, 'kernel_linked': False,
        'source': plan['source'], 'recipe': plan['recipe'], 'original_object_before': identity(original),
        'compiler': identity(argv[0]), 'argv': argv, 'cwd': plan['cwd'],
        'prepared_root': plan['prepared_root'],
        'protected_output_roots': plan['protected_output_roots']}
    output.mkdir(parents=True, exist_ok=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    with (output / 'compile.stdout').open('wb') as stdout, (output / 'compile.stderr').open('wb') as stderr:
        result = subprocess.run(argv, cwd=plan['cwd'], stdout=stdout, stderr=stderr, timeout=180)
    report.update(returncode=result.returncode, finished=time.time(),
        original_object_after=identity(original), stdout=identity(output / 'compile.stdout'), stderr=identity(output / 'compile.stderr'))
    report['original_object_unchanged'] = report['original_object_before'] == report['original_object_after']
    if result.returncode == 0:
        report['object'] = identity(output / 'route_a_qemu_rtc.o')
    report['status'] = 'compiled' if result.returncode == 0 and report['original_object_unchanged'] else 'failed'
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'argv'}, indent=2))
    return 0 if report['status'] == 'compiled' else 1


if __name__ == '__main__':
    raise SystemExit(main())
