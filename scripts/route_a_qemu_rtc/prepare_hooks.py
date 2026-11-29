#!/usr/bin/env python3
"""Prepare the two RTC hooks in a fresh directory, without modifying XNU input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


EXPECTED = {
    'iokit/Kernel/IOStartIOKit.cpp': (
        '4d3be81524800bf3eb8e3058c98c2dd0524496907d11396d18f0b8094967dcfb',
        'decd32d2ad5c89b45b246248d719b72d24e04c663175a6b9d4b4ed191c5a7a31'),
    'iokit/Kernel/IOPlatformExpert.cpp': (
        '2dff047ecfb18cdedcdc6f9f97c8fa6f730e088176598865c586b91545f74a56',
        'fdec5f359d7bcdc78124b333f84b96e47c8c68ac6b56c86ffed12adf83be3d19'),
}
PATCH_SHA256 = 'd6d3b0a575e07b36d83218105f61a91d38c17c0574e7b8ceec4ed05809f30d6f'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xnu-source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    source = args.xnu_source.resolve(strict=True)
    output = args.output.resolve()
    if source == output or source in output.parents or output in source.parents:
        raise ValueError('the fresh output must be outside the source tree')
    if output.exists():
        raise FileExistsError(output)
    patch = Path(__file__).resolve().parent / 'qemu-rtc-hooks.patch'
    if sha256(patch.read_bytes()) != PATCH_SHA256:
        raise ValueError('unexpected hook patch content')
    originals = {}
    for name, (before, _) in EXPECTED.items():
        originals[name] = (source / name).read_bytes()
        if sha256(originals[name]) != before:
            raise ValueError(f'XNU preimage differs: {name}')
    output.mkdir(parents=True, exist_ok=False)
    for tree in ['base', 'overlay']:
        for name, data in originals.items():
            path = output / tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    # Prevent a caller's enclosing repository or Git environment from redirecting
    # a check/application away from these owned copies.
    env = os.environ.copy()
    for name in ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE']:
        env.pop(name, None)
    env['GIT_CEILING_DIRECTORIES'] = str(output)
    report = {'schema': 'route-a-qemu-rtc-hooks-v2',
              'xnu_source': str(source), 'output': str(output),
              'patch_sha256': PATCH_SHA256, 'checks': [], 'files': []}
    stages = [('forward_check', 'base', ['--check']),
              ('apply_to_owned_copy', 'overlay', []),
              ('reverse_check', 'overlay', ['--check', '--reverse'])]
    for label, tree, options in stages:
        argv = ['git', 'apply', *options, str(patch)]
        result = subprocess.run(argv, cwd=output / tree, env=env,
                                capture_output=True, text=True)
        report['checks'].append({'label': label, 'argv': argv,
                                 'returncode': result.returncode,
                                 'stdout': result.stdout, 'stderr': result.stderr})
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        if result.returncode:
            raise RuntimeError(f'{label} failed: {result.stderr}')
    for name, (before, after) in EXPECTED.items():
        actual = sha256((output / 'overlay' / name).read_bytes())
        unchanged = (source / name).read_bytes() == originals[name]
        if actual != after or not unchanged:
            raise RuntimeError(f'postimage or input stability check failed: {name}')
        report['files'].append({'path': name, 'preimage_sha256': before,
                                'postimage_sha256': actual,
                                'input_unchanged': unchanged})
    report['passed'] = True
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
