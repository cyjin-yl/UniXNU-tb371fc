#!/usr/bin/env python3
"""Reuse the exact baseline and expose only LLVM's PAN instruction feature.

compile001 proved the old object byte-identical, but its generic CPU backend
rejected llvm.read_register("pan"). This follow-up preserves that failure and
adds the single backend feature needed by the unchanged checked PAN wrappers.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import time
import traceback

HELPER_SHA = '2965096174529cfd0656bc30da7f0c09eee48cfcd6cda9dddb8bdb1d8b6daef2'
BASE_REPORT_SHA = 'fb5ba5063fba6805cc9b13ca41ff434a3312a101ada5a8e4a914f0112400e1cb'
FEATURE_ARGS = ['-Xclang', '-target-feature', '-Xclang', '+pan']
BASE = Path('/work/continuation-20261127-triline-unixnu/xnu-copyio-pan-linux-11e/compile001')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    helper = Path(__file__).with_name('compile_copyio_pan.py')
    if hashlib.sha256(helper.read_bytes()).hexdigest() != HELPER_SHA:
        raise ValueError('baseline helper changed')
    spec = importlib.util.spec_from_file_location('copyio_baseline_recipe', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    base_report_pin = module.pinned(BASE / 'report.json', BASE_REPORT_SHA)
    base = json.loads((BASE / 'report.json').read_text())
    if not base.get('baseline_allocated_sections_equal') or not base.get('inputs_unchanged'):
        raise ValueError('baseline was not qualified')
    baseline_pin = module.pinned(BASE / 'baseline.o', module.OBJECT_SHA)
    planned = module.plan(args.output)
    if planned['inputs'] != base['inputs']:
        raise ValueError('inputs differ from the byte-identical baseline')
    if module.allocated_sections(BASE / 'baseline.o') != module.allocated_sections(planned['original']):
        raise ValueError('baseline section comparison changed')
    argv = planned['candidate'] + FEATURE_ARGS
    if len([x for x in argv if 'XNU_NATIVE_PAN' in x]) != 1:
        raise ValueError('conflicting PAN preprocessor definitions')
    if argv.count('-mcpu=generic') != 1 or argv.count('+pan') != 1:
        raise ValueError('CPU/PAN feature selection is not unique')
    output = planned['output']
    report = {'schema': 'route-a-copyio-native-pan-feature-compile-v1',
        'started': time.time(), 'status': 'running', 'guest_executed': False,
        'kernel_linked': False, 'driver': module.identity(__file__),
        'helper': module.identity(helper), 'baseline_receipt': base_report_pin,
        'baseline_object': baseline_pin, 'baseline_reused_without_recompile': True,
        'baseline_allocated_sections_equal': True,
        'original_object': module.identity(planned['original']),
        'inputs': planned['inputs'], 'argv_delta_without_feature': planned['argv_delta'],
        'additional_target_feature_arguments': FEATURE_ARGS,
        'feature_reason': 'compile001 actual invalid register pan for llvm.read_register; unchanged PAN builtins require the existing LLVM pan feature',
        'llvm_feature_reference': 'https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/AArch64Features.td',
        'cpu_unchanged': '-mcpu=generic', 'source_unchanged': True,
        'argv': argv, 'cwd': str(planned['cwd'])}
    output.mkdir(parents=True, exist_ok=False)
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    save()
    try:
        with (output / 'compile.stdout').open('wb') as stdout, (output / 'compile.stderr').open('wb') as stderr:
            result = subprocess.run(argv, cwd=planned['cwd'], stdout=stdout, stderr=stderr, timeout=180)
        report.update(returncode=result.returncode, stdout=module.identity(output / 'compile.stdout'),
                      stderr=module.identity(output / 'compile.stderr'))
        result.check_returncode()
        report['replacement_object'] = module.identity(output / 'copyio-pan.o')
        report['candidate_sections'] = module.allocated_sections(output / 'copyio-pan.o')
        report['status'] = 'compiled-and-baseline-checked'
    except BaseException as error:
        report.update(status='failed', error=repr(error), traceback=traceback.format_exc())
    finally:
        current = [module.identity(x['path']) for x in planned['inputs']]
        report['inputs_unchanged'] = current == planned['inputs']
        report['input_differences'] = [x['path'] for x, y in zip(planned['inputs'], current) if x != y]
        report['baseline_evidence_unchanged'] = (module.identity(BASE / 'report.json') == base_report_pin
            and module.identity(BASE / 'baseline.o') == baseline_pin
            and module.identity(helper)['sha256'] == HELPER_SHA)
        if not report['inputs_unchanged'] or not report['baseline_evidence_unchanged']:
            report['status'] = 'failed'
        report['finished'] = time.time()
        save()
        print(json.dumps({k: v for k, v in report.items() if k not in ('inputs', 'argv', 'candidate_sections', 'traceback', 'error')}, indent=2))
    return 0 if report['status'] == 'compiled-and-baseline-checked' else 1


if __name__ == '__main__':
    raise SystemExit(main())
