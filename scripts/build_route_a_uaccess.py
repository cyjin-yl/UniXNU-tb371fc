#!/usr/bin/env python3
"""Link the checked PAN initialization and user-copy objects into Route A.

This consumes both successful isolated compile receipts. It preserves the other
native objects and all link options, and does not change the runtime CPU,
page-table permissions or AMFI policy. --stage-only records the exact link
command without executing it. A successful link is not a boot qualification.

--copyio-only reproduces the prerequisite intermediate native used by the
arm_init compiler gate. It has no PAN bootstrap initialization and must not be
qualified as a complete userspace kernel. The default requires both objects.
"""
from pathlib import Path
import argparse
import json
import struct
import subprocess
import time

import build_route_a_vm_finalize as common
from build_route_a_qemu_platform import link_inputs, output_directory

BASELINE_SHA = '8f13f53c5840d92bbdca7099a35ee434ccdb15e5694af553649e6c0677f8b81d'
INPUTS = {
    'copyio': (('osfmk', 'arm64', 'copyio.c'),
        '3be70427aebd03f130de44ca06db5adcbf16a9576fa43b9ccc47a50f29930456',
        'c8dcc0ecab436cdb322d2d8ee6ac55bbe6692c8d9e8ca65e9214d6c871ff7315',
        '1d00d8d20dd406ca4a39d048f09642b502944e03c96a34e9b47d28a0edafb177'),
    'arm_init': (('osfmk', 'arm', 'arm_init.c'),
        '2c6790f4b784fa58f7cd626912000fc823b1ec5885b15eea6bb58357485320d7',
        '005710ec4cf797459a3b7e57dadfb4ab78d72843268c4b1c68cf28bebca911ba',
        '1c18ae98e1d8331eb954147a1b0e45eeb7396ebec40abff8d7e34468eede6bbd'),
}
FEATURE_ARGUMENTS = ['-Xclang', '-target-feature', '-Xclang', '+pan']


def qualified_object(label, receipt, receipt_sha):
    protected = [common.pin(receipt, receipt_sha)]
    compiled = json.loads(receipt.read_text())
    portable_schema = 'route-a-' + label.replace('_', '-') + '-native-pan-portable-v1'
    portable = compiled['schema'] == portable_schema
    if portable:
        common.require(compiled['status'] == 'compiled-and-object-checked'
                       and not compiled['stage_only'] and not compiled['baseline_section_differences']
                       and not compiled['input_differences'], 'portable compile or machine-code gate did not pass')
        commands = compiled['commands']
        common.require([(item['label'], item['returncode']) for item in commands] ==
                       [('baseline', 0), ('candidate', 0)], 'portable actual compilers did not pass')
        argv = commands[1]['argv']
        gate_identity = compiled['object_gate_report']
        protected.append(common.pin(gate_identity['path'], gate_identity['sha256']))
        gate = json.loads(Path(gate_identity['path']).read_text())
        expected_gate = portable_schema.replace('portable', 'object-gates')
        common.require(gate['schema'] == expected_gate and gate['passed'] is True
                       and gate['ordinary_arm64_abi'] is True, 'wrong or failed object machine-code gate')
        common.require(gate['baseline'] == compiled['baseline_object']
                       and gate['candidate'] == compiled['replacement_object'],
                       'object machine-code gate does not bind the compiled objects')
        common.require(len(gate['functions']) == (8 if label == 'copyio' else 3)
                       and all(item['passed'] is True for item in gate['functions']),
                       'object machine-code gate is incomplete')
    elif label == 'copyio':
        common.require(compiled['schema'] == 'route-a-copyio-native-pan-feature-compile-v1'
                       and compiled['status'] == 'compiled-and-baseline-checked',
                       'unexpected or unsuccessful actual copyio receipt')
        common.require(compiled['returncode'] == 0 and compiled['baseline_evidence_unchanged'] is True
                       and compiled['source_unchanged'] is True, 'copyio compile evidence changed or failed')
        argv = compiled['argv']
    else:
        common.require(compiled['schema'] == 'route-a-arm-init-native-pan-compile-v1'
                       and compiled['status'] == 'compiled-and-baseline-checked'
                       and not compiled['baseline_section_differences'] and not compiled['input_differences'],
                       'arm_init compile evidence changed or failed')
        common.require([(item['label'], item['returncode']) for item in compiled['commands']] ==
                       [('baseline', 0), ('candidate', 0)], 'arm_init actual compilers did not pass')
        common.require(compiled['baseline_object']['sha256'] == compiled['original_object']['sha256'],
                       'arm_init exact baseline object changed')
        item = compiled['baseline_object']
        protected.append(common.pin(item['path'], item['sha256']))
        argv = compiled['argv']
    for key in ('baseline_allocated_sections_equal', 'inputs_unchanged'):
        common.require(compiled[key] is True, label + ' compile gate failed: ' + key)
    common.require(compiled['additional_target_feature_arguments'] == FEATURE_ARGUMENTS,
                   'unexpected compiler feature change')
    common.require(argv.count('XNU_NATIVE_PAN=1') == argv.count('-mcpu=generic') == 1 and
                   not any('XNU_NATIVE_PAN=0' in item for item in argv),
                   label + ' must retain the generic CPU and enable the existing PAN source path')
    source_suffix, source_sha, original_object_sha, replacement_sha = INPUTS[label]
    source_inputs = [item for item in compiled['inputs']
                     if Path(item['path']).parts[-3:] == source_suffix]
    common.require(len(source_inputs) == 1 and source_inputs[0]['sha256'] == source_sha,
                   label + ' source identity is not the reviewed source')
    source = Path(source_inputs[0]['path']).resolve(strict=True)
    for item in compiled['inputs']:
        protected.append(common.pin(item['path'], item['sha256']))
    original, replacement = compiled['original_object'], compiled['replacement_object']
    common.require(original['sha256'] == original_object_sha, 'unexpected original ' + label + ' object')
    common.require(replacement['sha256'] == replacement_sha, 'unexpected qualified ' + label + ' replacement')
    if portable:
        item = compiled['baseline_object']
        common.require(item['sha256'] == original_object_sha, 'portable exact baseline object changed')
        protected.append(common.pin(item['path'], item['sha256']))
    protected += [common.pin(item['path'], item['sha256']) for item in (original, replacement)]
    common.require(struct.unpack_from('<4I', Path(replacement['path']).read_bytes()) ==
                   (0xfeedfacf, 0x100000c, 0, 1), label + ' replacement is not an ordinary ARM64 object')
    return dict(label=label, compile_report=protected[0], source=source_inputs[0],
                original_object=original, replacement_object=replacement), protected, source.parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('copyio-report', 'baseline-native', 'filelist', 'link-recipe',
                   'link-environment', 'output'):
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--copyio-report-sha256', required=True)
    parser.add_argument('--arm-init-report', type=Path)
    parser.add_argument('--arm-init-report-sha256')
    parser.add_argument('--copyio-only', action='store_true', help='build only the incomplete prerequisite native')
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    if args.copyio_only:
        common.require(args.arm_init_report is None and args.arm_init_report_sha256 is None,
                       'copyio-only must not silently ignore arm_init inputs')
    else:
        common.require(args.arm_init_report is not None and args.arm_init_report_sha256 is not None,
                       'the complete PAN increment requires both arm_init receipt arguments')
    protected = [common.pin(args.baseline_native, BASELINE_SHA)]
    replacements, prepared = [], set()
    selected = [('copyio', args.copyio_report, args.copyio_report_sha256)]
    if not args.copyio_only:
        selected.append(('arm_init', args.arm_init_report, args.arm_init_report_sha256))
    for label, receipt, receipt_sha in selected:
        replacement, inputs, source_root = qualified_object(label, receipt, receipt_sha)
        replacements.append(replacement)
        protected.extend(inputs)
        prepared.add(source_root)
    common.require(len(prepared) == 1, 'the two PAN objects must use the same prepared source tree')
    protected += [common.identity(path) for path in
                  (args.filelist, args.link_recipe, args.link_environment)]
    lines = args.filelist.read_text().splitlines()
    substitutions = {}
    for item in replacements:
        original, replacement = item['original_object'], item['replacement_object']
        common.require(lines.count(original['path']) == 1 and replacement['path'] not in lines,
                       'filelist does not identify exactly one original ' + item['label'] + ' object')
        substitutions[original['path']] = replacement['path']
    common.require(len(substitutions) == len(set(substitutions.values())) == len(selected),
                   'the selected PAN phase requires distinct object replacements')
    previous = json.loads(args.link_recipe.read_text())['command']
    link = previous['argv'].copy()
    common.require(link.count('-filelist') == link.count('-o') == 1,
                   'unexpected native link command')
    environments = [item for item in json.loads(args.link_environment.read_text())
                    if '-filelist' in item['argv']]
    common.require(len(environments) == 1, 'native link environment is ambiguous')
    output = output_directory(args.output, prepared.pop(), Path(__file__).resolve().parents[1],
                              [item['path'] for item in protected])
    output.mkdir(parents=True)
    report = dict(schema='route-a-native-uaccess-v2', status='failed', started=time.time(),
        kernel_executed=False, whole_kernel_recompiled=False, compiler_cpu_unchanged=True,
        sole_target_feature_added='PAN', stage_only=args.stage_only,
        phase='copyio-only-prerequisite' if args.copyio_only else 'complete-pan-increment',
        bootstrap_pan_initialization_included=not args.copyio_only,
        userspace_qualified=False,
        replacements=replacements, protected_inputs=protected)
    try:
        final_lines = [substitutions.get(line, line) for line in lines]
        filelist = output / 'native.filelist'
        filelist.write_text('\n'.join(final_lines) + '\n')
        native = output / 'kernel.fileset-input.macho'
        link[link.index('-filelist') + 1] = str(filelist)
        link[link.index('-o') + 1] = str(native)
        for index, item in enumerate(link):
            if item.startswith('-Wl,-map,'):
                link[index] = '-Wl,-map,' + str(output / 'kernel.map')
        environment = dict(environments[0]['environment'], TMPDIR=str(output / 'tmp-link'))
        Path(environment['TMPDIR']).mkdir()
        command = dict(argv=link, cwd=previous['cwd'], environment=environment)
        (output / 'link.json').write_text(json.dumps(dict(command=command), indent=2) + '\n')
        before = [common.identity(path) for path in link_inputs(link, final_lines)]
        (output / 'link-inputs-before.json').write_text(json.dumps(before, indent=2) + '\n')
        if args.stage_only:
            report['status'] = 'staged'
        else:
            with (output / 'link.stdout').open('wb') as stdout, (output / 'link.stderr').open('wb') as stderr:
                result = subprocess.run(link, cwd=command['cwd'], env=environment,
                    stdout=stdout, stderr=stderr, timeout=300)
            report['link_exit_code'] = result.returncode
            common.require(result.returncode == 0, 'native link failed; inspect preserved logs')
            report['kernel'] = common.identity(native)
            report['symbol_contract'] = common.verify_symbols(args.baseline_native, native)
            common.require(not report['symbol_contract']['compiler_local_diagnostic_labels_renumbered'],
                           'the PAN increment unexpectedly renumbered prior diagnostic labels')
            report['status'] = 'linked'
        common.require(before == [common.identity(item['path']) for item in before], 'link inputs changed')
        common.require(protected == [common.identity(item['path']) for item in protected],
                       'protected compile or baseline inputs changed')
        report.update(link_inputs_unchanged=len(before), protected_inputs_unchanged=True)
    except Exception as error:
        report.update(status='failed', error=repr(error))
    report['finished'] = time.time()
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report.get(key) for key in ('status', 'error', 'kernel', 'kernel_executed')}, indent=2))
    return report['status'] not in ('staged', 'linked')


if __name__ == '__main__':
    raise SystemExit(main())
