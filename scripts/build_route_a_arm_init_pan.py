#!/usr/bin/env python3
"""Compile only the existing boot/CPU/idle PAN initialization for ordinary ARM64.

Use explicit pinned inputs and a fresh isolated output. The baseline must
reproduce the linked original before enabling the existing PAN initialization.
--stage-only records commands without compiling. Never links or runs a guest.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import time
import traceback

FEATURE_ARGS = ['-Xclang', '-target-feature', '-Xclang', '+pan']
RECIPE_SHA = '6ec35f1fd7a60bd333c47d0855aae90d8f4d3d8b75ce2210ac7fb2a5533e47a2'
SOURCE_SHA = '2c6790f4b784fa58f7cd626912000fc823b1ec5885b15eea6bb58357485320d7'
OBJECT_SHA = '005710ec4cf797459a3b7e57dadfb4ab78d72843268c4b1c68cf28bebca911ba'
BOARD_SHA = '72f19d77aeae88bbf67c75091f0041388fc41192ee5181d49d238889929c8d51'
NATIVE_SHA = '229d645c81252c03f49756e23c86f8aeb604bcff87d609920b57075c67beb09f'


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return {'path': str(path), 'size': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def pinned(path, expected):
    record = identity(path)
    if record['sha256'] != expected:
        raise ValueError(f'input SHA-256 mismatch: {path}')
    return record


def allocated_sections(path):
    """Compare all non-debug section bytes, zero-fill sizes and relocations."""
    data = Path(path).read_bytes()
    if struct.unpack_from('<IiiI', data) != (0xfeedfacf, 0x100000c, 0, 1):
        raise ValueError('expected ordinary ARM64 Mach-O object')
    at = 32
    result = {}
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        if size < 8 or at + size > len(data):
            raise ValueError('invalid load command')
        if cmd == 0x19:
            for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                fields = struct.unpack_from('<16s16sQQIIIIIIII', data, at + 72 + 80 * i)
                name, seg = (fields[j].split(b'\0')[0].decode() for j in (0, 1))
                if seg == '__DWARF' or fields[8] & 0x02000000:
                    continue
                addr, length, offset, alignment, reloff, nreloc, flags = fields[2:9]
                zero_fill = flags & 0xff in (1, 0xc, 0x12)
                payload = b'' if zero_fill else data[offset:offset + length]
                relocations = data[reloff:reloff + nreloc * 8]
                if (not zero_fill and len(payload) != length) or len(relocations) != nreloc * 8:
                    raise ValueError('section exceeds object bounds')
                key = seg + ',' + name
                if key in result:
                    raise ValueError('duplicate section identity')
                result[key] = {'address': addr, 'size': length, 'alignment': alignment,
                    'flags': flags, 'zero_fill': zero_fill,
                    'sha256': hashlib.sha256(payload).hexdigest(),
                    'relocations': nreloc,
                    'relocations_sha256': hashlib.sha256(relocations).hexdigest()}
        at += size
    return result


def plan(requested_output, recipe_path, baseline_native, filelist, manifest):
    # All input pinning and destination validation precedes the first mkdir.
    recipe_path = Path(recipe_path).resolve(strict=True)
    baseline_native = Path(baseline_native).resolve(strict=True)
    filelist, manifest = Path(filelist).resolve(strict=True), Path(manifest).resolve(strict=True)
    recipe_pin = pinned(recipe_path, RECIPE_SHA)
    recipe = json.loads(recipe_path.read_text().rstrip().rstrip(','))
    source = Path(recipe['file']).resolve()
    if source.parts[-3:] != ('osfmk', 'arm', 'arm_init.c'):
        raise ValueError('recipe source is not the prepared arm_init TU')
    prepared = source.parents[2]
    cwd = Path(recipe['directory']).resolve()
    original = (cwd / recipe['output']).resolve()
    records = [recipe_pin, pinned(source, SOURCE_SHA), pinned(original, OBJECT_SHA),
               pinned(baseline_native, NATIVE_SHA)]
    headers = [prepared / 'pexpert/pexpert/arm64/BCM2837.h',
               cwd.parents[2] / 'EXPORT_HDRS/pexpert/pexpert/arm64/BCM2837.h']
    records.extend(pinned(path, BOARD_SHA) for path in headers)
    if filelist.read_text().splitlines().count(str(original)) != 1:
        raise ValueError('linked file list does not uniquely select original object')
    linked = [x for x in json.loads(manifest.read_text()) if x['path'] == str(original)]
    if len(linked) != 1 or linked[0]['sha256'] != OBJECT_SHA:
        raise ValueError('linked input receipt does not match original object')
    argv = recipe['arguments'][:]
    if argv.count(recipe['file']) != 1 or argv.count('-o') != 1:
        raise ValueError('ambiguous recipe source/output')
    if argv[argv.index('-o') + 1] != recipe['output']:
        raise ValueError('recorded output mismatch')
    pan_indices = [i for i, arg in enumerate(argv) if 'XNU_NATIVE_PAN' in arg]
    if len(pan_indices) != 1 or argv[pan_indices[0]] != 'XNU_NATIVE_PAN=0' or argv[pan_indices[0] - 1] != '-D':
        raise ValueError('expected exactly one separated PAN=0 define')
    if set(argv).intersection({'-MD', '-MMD', '-MF', '-MJ', '-save-temps',
                              '-ftime-trace', '-serialize-diagnostics'}):
        raise ValueError('recipe requests additional compiler outputs')
    depfile = cwd / 'arm_init.d'
    # The first make rule has continued lines; later -MP phony targets are not
    # dependencies. Record each real input only once, preserving its path.
    first_rule = depfile.read_text().replace('\\\n', ' ').splitlines()[0]
    dependencies = sorted({str((cwd / x).resolve()) for x in shlex.split(first_rule.split(':', 1)[1])})
    records.extend(identity(path) for path in dependencies)
    records.extend(identity(path) for path in (depfile, filelist, manifest, Path(argv[0])))
    unique = {x['path']: x for x in records}
    records = [unique[k] for k in sorted(unique)]
    output_request = Path(os.path.abspath(requested_output))
    if output_request.exists() or output_request.is_symlink():
        raise ValueError('output must be fresh')
    output = output_request.resolve()
    protected = {prepared, cwd, recipe_path.parent, baseline_native.parent,
                 filelist.parent, manifest.parent, Path(__file__).resolve().parent}
    for start in (prepared, Path(__file__).resolve().parent):
        for parent in (start, *start.parents):
            if (parent / '.git').exists() or (parent / '.git').is_symlink():
                protected.add(parent)
    if any(output_request.is_relative_to(x) or output.is_relative_to(x) for x in protected):
        raise ValueError('output is inside a protected input tree')
    if output.exists() or output.is_symlink():
        raise ValueError('resolved output must be fresh')
    if any(x.is_symlink() and not x.exists() for x in output_request.parents):
        raise ValueError('output has dangling symlink parent')
    baseline = argv[:]
    baseline[baseline.index('-o') + 1] = str(output / 'baseline.o')
    candidate = baseline[:]
    candidate[candidate.index('-o') + 1] = str(output / 'arm-init-pan.o')
    candidate[pan_indices[0]] = 'XNU_NATIVE_PAN=1'
    differences = [{'index': i, 'baseline': a, 'candidate': b}
                   for i, (a, b) in enumerate(zip(baseline, candidate)) if a != b]
    if len(differences) != 2:
        raise ValueError('unexpected compile command delta')
    candidate += FEATURE_ARGS
    return {'output': output, 'cwd': cwd, 'original': original, 'native': baseline_native,
            'baseline': baseline, 'candidate': candidate, 'inputs': records,
            'argv_delta': differences, 'protected': sorted(str(x) for x in protected)}


def main():
    parser = argparse.ArgumentParser()
    for option in ('recipe', 'baseline-native', 'filelist', 'input-manifest', 'output'):
        parser.add_argument('--' + option, required=True, type=Path)
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    planned = plan(args.output, args.recipe, args.baseline_native, args.filelist, args.input_manifest)
    output = planned['output']
    report = {'schema': 'route-a-arm-init-native-pan-portable-v1',
        'started': time.time(), 'status': 'running', 'guest_executed': False,
        'kernel_linked': False, 'driver': identity(__file__),
        'original_object': identity(planned['original']),
        'inputs': planned['inputs'], 'argv_delta': planned['argv_delta'],
        'protected_output_roots': planned['protected'], 'stage_only': args.stage_only,
        'additional_target_feature_arguments': FEATURE_ARGS,
        'commands': [{'label': label, 'argv': planned[label], 'cwd': str(planned['cwd'])}
                     for label in ('baseline', 'candidate')]}
    output.mkdir(parents=True, exist_ok=False)
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    save()
    try:
        for label in (() if args.stage_only else ('baseline', 'candidate')):
            argv = planned[label]
            command = next(x for x in report['commands'] if x['label'] == label)
            save()
            with (output / (label + '.stdout')).open('wb') as stdout, (output / (label + '.stderr')).open('wb') as stderr:
                result = subprocess.run(argv, cwd=planned['cwd'], stdout=stdout, stderr=stderr, timeout=180)
            command.update(returncode=result.returncode,
                stdout=identity(output / (label + '.stdout')),
                stderr=identity(output / (label + '.stderr')))
            save()
            result.check_returncode()
            if label == 'baseline':
                before = allocated_sections(planned['original'])
                after = allocated_sections(output / 'baseline.o')
                report['baseline_sections'] = after
                report['baseline_section_differences'] = [k for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]
                report['baseline_allocated_sections_equal'] = before == after
                report['baseline_object'] = identity(output / 'baseline.o')
                save()
                if before != after:
                    raise ValueError('baseline allocated sections do not match linked original')
        if args.stage_only:
            report['status'] = 'staged'
        else:
            report['replacement_object'] = identity(output / 'arm-init-pan.o')
            report['candidate_sections'] = allocated_sections(output / 'arm-init-pan.o')
            sys.path.insert(0, str(Path(__file__).resolve().parent / 'route_a_arm_init_pan'))
            from verify_arm_init_pan import verify
            gates = verify(output / 'baseline.o', output / 'arm-init-pan.o', planned['native'])
            (output / 'pan-object-gates.json').write_text(json.dumps(gates, indent=2) + '\n')
            report['object_gate_report'] = identity(output / 'pan-object-gates.json')
            report['status'] = 'compiled-and-object-checked'
    except BaseException as error:
        report.update(status='failed', error=repr(error), traceback=traceback.format_exc())
    finally:
        current = [identity(x['path']) for x in planned['inputs']]
        report['inputs_unchanged'] = current == planned['inputs']
        report['input_differences'] = [x['path'] for x, y in zip(planned['inputs'], current) if x != y]
        if not report['inputs_unchanged']:
            report['status'] = 'failed'
        report['finished'] = time.time()
        save()
        print(json.dumps({k: v for k, v in report.items() if k not in ('inputs', 'commands', 'baseline_sections', 'candidate_sections')}, indent=2))
    return 0 if report['status'] in ('staged', 'compiled-and-object-checked') else 1


if __name__ == '__main__':
    raise SystemExit(main())
