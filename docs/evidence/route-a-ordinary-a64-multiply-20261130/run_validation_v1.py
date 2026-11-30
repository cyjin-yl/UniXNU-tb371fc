#!/usr/bin/env python3
"""Validate a fixed, public/synthetic-only multiply candidate; never start a guest."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import traceback

BASE_COMMIT = '22d4b705d0228d24e83e5bf8a5a0bd148b293d53'
SUITES = {
    'test_route_a_nontpro_addressing.py': 27,
    'test_route_a_nontpro_bitops.py': 27,
    'test_route_a_nontpro_conditionals.py': 14,
    'test_route_a_nontpro_stack.py': 23,
    'test_route_a_nontpro_state.py': 23,
    'test_route_a_nontpro_multiply.py': 26,
    'test_route_a_nontpro_multiply_decode.py': 5,
}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, indent=2) + '\n')
    temp.replace(path)


def snapshot(repo, manifest):
    expected = manifest['validation_inputs']
    actual = {str(p.relative_to(repo)) for p in repo.rglob('*') if p.is_file()}
    require(actual == set(expected), 'qualification input path set differs')
    result = {}
    for name, pin in expected.items():
        path = repo / name
        require(path.is_file() and not path.is_symlink(), 'not an independent regular source: ' + name)
        require(path.resolve().is_relative_to(repo), 'input escapes source directory')
        result[name] = {'sha256': sha(path), 'bytes': path.stat().st_size}
        require(result[name] == pin, 'qualification source changed: ' + name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--runner-sha256', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    require(__debug__ and sys.flags.optimize == 0, 'Python assertions must remain enabled')
    require(sha(__file__) == args.runner_sha256, 'runner bytes differ')
    require(sha(args.manifest) == args.manifest_sha256, 'candidate manifest differs')
    repo = args.repo.resolve(strict=True)
    out = args.out.resolve()
    require(not out.is_relative_to(repo), 'results must stay outside the source snapshot')
    out.mkdir(parents=True, exist_ok=False)
    manifest = json.loads(args.manifest.read_text())
    report = {'schema': 'route-a-public-scalar-multiply-qualification-v1',
              'source_base': BASE_COMMIT, 'candidate_manifest_sha256': args.manifest_sha256,
              'runner_sha256': args.runner_sha256, 'started_epoch': time.time(),
              'passed': False, 'commands': [], 'suites': [],
              'target_guest_executed': False, 'original_inputs_read': False}
    try:
        require(manifest['base_commit'] == BASE_COMMIT and len(manifest['validation_inputs']) == 13,
                'unexpected source baseline or input count')
        report['source_before'] = snapshot(repo, manifest)
        report['priority'] = {'pid': os.getpid(), 'nice': os.getpriority(os.PRIO_PROCESS, 0),
            'ionice': subprocess.check_output(['ionice', '-p', str(os.getpid())], text=True).strip()}
        require(report['priority']['nice'] == 10 and 'best-effort' in report['priority']['ionice'] and
                'prio 7' in report['priority']['ionice'], 'run inside the container at nice 10 / IO 2:7')

        def command(name, argv, *, timeout=120):
            started = time.time()
            child = subprocess.Popen(argv, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={**os.environ, 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
            item = {'name': name, 'argv': argv, 'pid': child.pid,
                    'nice': os.getpriority(os.PRIO_PROCESS, child.pid), 'started_epoch': started}
            try:
                stdout, stderr = child.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                item['timed_out'] = True
                child.kill()
                stdout, stderr = child.communicate(timeout=10)
            item.update(returncode=child.returncode, reaped=True, finished_epoch=time.time())
            (out / (name + '.stdout')).write_bytes(stdout)
            (out / (name + '.stderr')).write_bytes(stderr)
            item.update(stdout_sha256=sha(out / (name + '.stdout')),
                        stderr_sha256=sha(out / (name + '.stderr')))
            report['commands'].append(item)
            save(out / 'result.json', report)
            require(item['nice'] == 10, 'subprocess priority differs: ' + name)
            require(not item.get('timed_out') and child.returncode == 0, 'command failed: ' + name)
            return stdout.decode(), stderr.decode()

        versions = {}
        for tool in ('llvm-mc-19', 'aarch64-linux-gnu-as', 'aarch64-linux-gnu-objcopy'):
            require(shutil.which(tool), 'missing existing qualified tool: ' + tool)
            stdout, _ = command(tool + '-version', [tool, '--version'], timeout=15)
            versions[tool] = stdout.splitlines()[0]
        require(re.search(r'\bversion 19\.', versions['llvm-mc-19']), 'LLVM MC is not version 19')
        for tool in ('aarch64-linux-gnu-as', 'aarch64-linux-gnu-objcopy'):
            require(re.search(r'\b2\.44(?:\D|$)', versions[tool]), 'GNU tool is not 2.44: ' + tool)
        import capstone
        require(capstone.__version__ == '5.0.6', 'Capstone differs from repository requirement')
        report['tools'] = {'python': sys.version, 'capstone': capstone.__version__, **versions}

        vectors = json.loads((repo / 'tests/fixtures/route_a_nontpro_multiply.json').read_text())['vectors']
        require(len(vectors) == 18, 'authored vector count differs')
        assembly = '.text\n' + '\n'.join(v['asm'] for v in vectors.values()) + '\n'
        source = out / 'vectors.S'
        source.write_text(assembly)
        command('llvm-assemble', ['llvm-mc-19', '-triple=aarch64-none-linux-gnu', '-filetype=obj',
                                 str(source), '-o', str(out / 'llvm.o')], timeout=30)
        command('gnu-assemble', ['aarch64-linux-gnu-as', '-march=armv8-a', str(source),
                                '-o', str(out / 'gnu.o')], timeout=30)
        for name in ('llvm', 'gnu'):
            command(name + '-text', ['aarch64-linux-gnu-objcopy', '-O', 'binary', '-j', '.text',
                                    str(out / (name + '.o')), str(out / (name + '.bin'))], timeout=15)
        expected = b''.join(struct.pack('<I', int(v['word'], 16)) for v in vectors.values())
        require((out / 'llvm.bin').read_bytes() == expected == (out / 'gnu.bin').read_bytes(),
                'independent assembler bytes disagree with the authored words')
        report['assembler'] = {'passed': True, 'vectors': 18, 'text_bytes': len(expected),
            'text_sha256': hashlib.sha256(expected).hexdigest(), 'assembly_sha256': sha(source),
            'fixture_sha256': sha(repo / 'tests/fixtures/route_a_nontpro_multiply.json')}

        for index, (suite, expected_count) in enumerate(SUITES.items()):
            _, stderr = command('suite-' + str(index + 1),
                [sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-p', suite, '-v'])
            found = re.search(r'^Ran (\d+) tests? in ', stderr, re.M)
            require(found and int(found.group(1)) == expected_count and
                    re.search(r'^OK\s*$', stderr, re.M) and 'skipped' not in stderr.lower(),
                    'suite count/result/skip differs: ' + suite)
            report['suites'].append({'suite': suite, 'passed': True, 'tests': expected_count, 'skips': 0})
            save(out / 'result.json', report)
        report['tests'] = sum(s['tests'] for s in report['suites'])
        require(report['tests'] == 145, 'complete test total differs')
        report['source_after'] = snapshot(repo, manifest)
        report['source_unchanged'] = report['source_before'] == report['source_after']
        report['passed'] = report['source_unchanged']
    except BaseException as error:
        report['error'] = f'{type(error).__name__}: {error}'
        report['traceback'] = traceback.format_exc()
    finally:
        report['finished_epoch'] = time.time()
        save(out / 'result.json', report)
        print(json.dumps(report, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
