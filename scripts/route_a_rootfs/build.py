#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the read-only APFS exporter from exact, already-downloaded sources.

The input archives stay untouched. All extraction, patched dependencies, Go
cache, module cache and outputs belong to a fresh directory. --stage-only
checks the exact production source overlay without claiming compilation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import time


HERE = Path(__file__).resolve().parent


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def pin(path, expected):
    require(not path.is_symlink(), 'input archive must not be a symlink')
    path = path.resolve(strict=True)
    require(path.is_file() and digest(path) == expected, 'input archive SHA-256 differs: ' + str(path))
    return path


def source_archive(path, root):
    # This runs before mkdir too; a pinned archive is still not permission to
    # write outside the owned extraction directory.
    with tarfile.open(path) as archive:
        members = archive.getmembers()
        require(len(members) <= 100_000, 'archive entry count exceeds bound')
        for member in members:
            pieces = member.name.rstrip('/').split('/')
            require(pieces[0] == root and all(p not in ('', '.', '..') for p in pieces),
                    'archive member leaves its declared root')
            require(member.isdir() or member.isfile() or member.issym() or member.islnk(),
                    'archive contains a device or other special entry')
    return members


def output_directory(value, protected):
    output = value.resolve()
    require(not value.is_symlink() and not output.exists(), 'fresh output directory required')
    require(output.parent.is_dir(), 'output parent must exist')
    for root in protected:
        root = root.resolve()
        require(output != root and root not in output.parents, 'output overlaps a protected input tree')
    return output


def go_environment(output, module_proxy):
    # Go's telemetry configuration is not controlled by GOENV. On Linux it
    # lives under XDG_CONFIG_HOME, so both must be scoped to this build before
    # invoking even `go telemetry off`. Do not change the account's settings.
    return dict(os.environ, GOROOT=str(output / 'go'), GOMAXPROCS='1', GOMEMLIMIT='1536MiB',
                GOCACHE=str(output / 'go-cache'), GOMODCACHE=str(output / 'go-modules'),
                GOTMPDIR=str(output / 'go-temp'), GOPROXY=module_proxy, GOSUMDB='off',
                GOTOOLCHAIN='local', GOENV='off', XDG_CONFIG_HOME=str(output / 'go-config'),
                GODEBUG='goindex=0')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go-archive', required=True, type=Path)
    parser.add_argument('--ipsw-archive', required=True, type=Path)
    parser.add_argument('--apfs-archive', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--module-proxy', default='https://proxy.golang.org',
                        help='Go module proxy; checksums must remain in the two pinned go.sum files')
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    source_pins = json.loads((HERE / 'sources.json').read_text())
    upstream = {v['repo']: v for v in source_pins['sources']}
    inputs = {
        'go': pin(args.go_archive, source_pins['go']['sha256']),
        'ipsw': pin(args.ipsw_archive, upstream['ipsw']['archive_sha256']),
        'go-apfs': pin(args.apfs_archive, upstream['go-apfs']['archive_sha256']),
    }
    roots = {'go': 'go', **{name: name + '-' + upstream[name]['commit'] for name in upstream}}
    for name, archive in inputs.items():
        source_archive(archive, roots[name])
    package_files = sorted(p for p in HERE.rglob('*') if p.is_file() and
                           '__pycache__' not in p.parts and p.suffix != '.pyc')
    before = {str(p): digest(p) for p in list(inputs.values()) + package_files}
    protected = [HERE] + [p.parent for p in inputs.values()]
    protected += [parent for parent in HERE.parents if (parent / '.git').exists()]
    output = output_directory(args.output, protected)
    require(shutil.disk_usage(output.parent).free >= 3 << 30, 'build requires 3 GiB of free workspace')
    output.mkdir(mode=0o700)
    report = {'schema': 'route-a-rootfs-portable-build-v1', 'status': 'staging',
              'inputs': before, 'commands': [], 'guest_executed': False}

    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

    def run(label, argv, cwd, env=None):
        started = time.monotonic()
        with (output / (label + '.stdout')).open('x') as out, (output / (label + '.stderr')).open('x') as err:
            value = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, stdout=out, stderr=err)
        report['commands'].append({'label': label, 'argv': [str(x) for x in argv], 'cwd': str(cwd),
                                   'returncode': value.returncode, 'seconds': time.monotonic() - started})
        save()
        require(value.returncode == 0, label + ' failed; original diagnostic files retained')

    try:
        for name, archive in inputs.items():
            with tarfile.open(archive) as stream:
                stream.extractall(output, filter='data')
        ipsw, apfs = output / roots['ipsw'], output / roots['go-apfs']
        # The type-4 zlib reader keeps a bounded table and lazy 64 KiB
        # chunks; large logical files never require whole-file decoding.
        for name in ('go-apfs-zlib-resource.patch', 'go-apfs-directory-formats.patch'):
            run('apply-' + name, ['patch', '--batch', '--fuzz=0', '-p1', '-i', HERE / 'patches' / name], apfs)
        for path in (HERE / 'goapfs').glob('*.go'):
            shutil.copyfile(path, apfs / path.name)
        tool = output / 'tool'
        tool.mkdir()
        for path in HERE.glob('*.go'):
            shutil.copyfile(path, tool / path.name)
        module = (HERE / 'go.mod.in').read_text().replace('@IPSW_SOURCE@', json.dumps(str(ipsw))).replace('@APFS_SOURCE@', json.dumps(str(apfs)))
        (tool / 'go.mod').write_text(module)
        trusted = set((ipsw / 'go.sum').read_text().splitlines()) | set((apfs / 'go.sum').read_text().splitlines())
        (tool / 'go.sum').write_text('\n'.join(sorted(trusted)) + '\n')
        overlay = {}
        for name, expected in source_pins['qualified_overlay'].items():
            path = apfs / name[len('goapfs/'):] if name.startswith('goapfs/') else tool / name
            actual = digest(path)
            require(actual == expected, 'staged production overlay differs: ' + name)
            overlay[name] = actual
        report['production_overlay'] = overlay
        go = output / 'go/bin/go'
        env = go_environment(output, args.module_proxy)
        (output / 'go-temp').mkdir()
        commands = [
            ('disable-go-telemetry', [go, 'telemetry', 'off'], tool),
            ('reader-tests', [go, 'test', '-mod=readonly', '-p=1', '-run', 'TestReader|TestRouteA', '-v', '.'], apfs),
            ('archive-tests', [go, 'test', '-mod=readonly', '-p=1', '-v', '.'], tool),
            ('build', [go, 'build', '-mod=readonly', '-p=1', '-o', output / 'route-a-rootfs', '.'], tool),
        ]
        report['planned_commands'] = [{'label': label, 'argv': [str(x) for x in argv], 'cwd': str(cwd)}
                                      for label, argv, cwd in commands]
        report['go_environment'] = {key: env[key] for key in ('GOROOT', 'GOMAXPROCS', 'GOMEMLIMIT', 'GOCACHE', 'GOMODCACHE', 'GOTMPDIR', 'GOPROXY', 'GOSUMDB', 'GOTOOLCHAIN', 'GOENV', 'XDG_CONFIG_HOME', 'GODEBUG')}
        if args.stage_only:
            report['status'] = 'staged-production-source-equal'
        else:
            for label, argv, cwd in commands:
                run(label, argv, cwd, env)
                for root in (apfs, tool):
                    require(set((root / 'go.sum').read_text().splitlines()) <= trusted,
                            'module operation introduced a checksum absent from pinned sources')
            report['binary'] = {'bytes': (output / 'route-a-rootfs').stat().st_size,
                                'sha256': digest(output / 'route-a-rootfs')}
            report['status'] = 'compiled-and-tested'
    except BaseException as exc:
        report['status'] = 'failed'
        report['error'] = str(exc)
        raise
    finally:
        report['inputs_unchanged'] = all(digest(Path(path)) == value for path, value in before.items())
        save()
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
