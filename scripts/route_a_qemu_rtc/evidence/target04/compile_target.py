#!/usr/bin/env python3
"""Compile only this owned RTC TU using the linked native IORTC recipe."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    original = Path('/work/route-a-continue-20261123/kernel-build/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IORTC.cpo')
    recipe_path = original.with_name(original.name + '.json')
    assert identity(recipe_path)['sha256'] == '00d2c3037d2737d086a19f34199f50d1fc8425beb70e2ad5b69833180f03ed3f'
    recipe = json.loads(recipe_path.read_text().rstrip().rstrip(','))
    source = root / 'source/route_a_qemu_rtc.cpp'
    argv = recipe['arguments'][:]
    assert argv.count(recipe['file']) == 1 and argv.count('-o') == 1
    assert not set(argv).intersection({'-MD', '-MMD', '-MF', '-MJ', '-save-temps', '-ftime-trace', '-serialize-diagnostics'})
    argv[argv.index(recipe['file'])] = str(source)
    argv[argv.index('-o') + 1] = str(output / 'route_a_qemu_rtc.o')
    # The backend uses IOKit's declared descriptor/map API; no extra private
    # compilation domain or security configuration is required.
    argv.insert(1, '-DXNU_ROUTE_A_QEMU_RTC=1')
    report = {'schema': 'route-a-qemu-rtc-target-compile-v1', 'started': time.time(),
        'status': 'running', 'guest_executed': False, 'kernel_linked': False,
        'source': identity(source), 'recipe': identity(recipe_path), 'original_object_before': identity(original),
        'compiler': identity(argv[0]), 'argv': argv, 'cwd': recipe['directory']}
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    with (output / 'compile.stdout').open('wb') as stdout, (output / 'compile.stderr').open('wb') as stderr:
        result = subprocess.run(argv, cwd=recipe['directory'], stdout=stdout, stderr=stderr, timeout=180)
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
