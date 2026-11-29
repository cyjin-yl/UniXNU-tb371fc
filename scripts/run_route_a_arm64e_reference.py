#!/usr/bin/env python3
"""Build the isolated arm64e ARMv8.5 symbol/layout reference; never execute it.

The prepared ordinary-arm64 source, SDK, archives, and installed compiler remain
inputs. All source patches, objects, logs, and the comparison image go into a new
output directory. Run under the site's existing container and heavy-job lease.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def file_hash(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def qualified_compiler(clang, ir_path, runtime_path):
    semantic = json.loads(ir_path.read_bytes())
    runtime = json.loads(runtime_path.read_bytes())
    digest = file_hash(clang)
    checks = semantic.get('checks', [])
    if not (len(checks) >= 38 and all(c.get('passed') is True for c in checks)
            and semantic.get('passed') == semantic.get('total') == len(checks)
            and digest == semantic.get('sha256') == runtime.get('compiler_sha256')
            and runtime.get('status') == 'passed'
            and runtime.get('positive_exit') == 0
            and runtime.get('forged_zero_exit') == 42
            and runtime.get('forged_zero_esr') == '0x72000002'):
        raise ValueError('compiler identity or authenticated-null qualification does not match')
    return digest


def check_lto(tree, env, liblto, ld):
    """Require real code generation before starting the full comparison build."""
    source = tree / 'lto-probe.c'
    source.write_text('struct Slot { void *__ptrauth(2,1,0,"authenticates-null-values") value; };\n'
                      'void nullset(struct Slot *s) { s->value=0; }\n'
                      'void *nullget(struct Slot *s) { return s->value; }\n')
    native = tree / 'lto-probe-native.c'
    native.write_text('long authnull_lto_native_anchor = 1;\n')
    generated = tree / 'lto-probe-generated.o'
    commands = [
        ['xcrun', 'clang', '-mkernel', '-ffreestanding', '-O2', '-flto', '-c',
         str(source), '-o', str(tree / 'lto-probe.bc')],
        ['xcrun', 'clang', '-mkernel', '-ffreestanding', '-O2', '-fno-lto', '-c',
         str(native), '-o', str(tree / 'lto-probe-native.o')],
        [str(ld), '-v'],
        [str(ld), '-r', '-arch', 'arm64e', '-ios_version_min', '27.0',
         '-keep_private_externs', '-object_path_lto', str(generated),
         '-o', str(tree / 'lto-probe-linked.o'), str(tree / 'lto-probe-native.o'),
         str(tree / 'lto-probe.bc')],
    ]
    report = dict(status='running', liblto_sha256=file_hash(liblto),
                  linker_sha256=file_hash(ld), commands=[])
    report_path = tree / 'lto-probe.json'
    for index, argv in enumerate(commands):
        log_path = tree / f'lto-probe-{index}.log'
        with log_path.open('w') as log:
            result = subprocess.run(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        report['commands'].append(dict(argv=argv, exit=result.returncode, log=str(log_path)))
        report_path.write_text(json.dumps(report, indent=2) + '\n')
        if result.returncode:
            report['status'] = 'failed'
            report_path.write_text(json.dumps(report, indent=2) + '\n')
            raise SystemExit(f'LTO probe failed; see {log_path}')
    if not generated.is_file() or generated.read_bytes()[:4] != bytes.fromhex('cffaedfe'):
        report['status'] = 'failed-no-Mach-O-codegen'
        report_path.write_text(json.dumps(report, indent=2) + '\n')
        raise SystemExit('ld64 did not generate the LTO object; inspect the bound libLTO')
    report.update(status='passed', generated_sha256=file_hash(generated))
    report_path.write_text(json.dumps(report, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path,
                        help='new directory; previous attempts are never overwritten')
    parser.add_argument('--source', required=True, type=Path,
                        help='prepared XNU source directory')
    parser.add_argument('--sdk', required=True, type=Path, help='prepared fakeroot SDK')
    parser.add_argument('--prepared-build', required=True, type=Path,
                        help='retained kernel build containing compiler-rt, Libc, and libdispatch source caches')
    parser.add_argument('--platform-root', required=True, type=Path,
                        help='retained public ArmCpu/ArmDTPlatform source and provenance directory')
    parser.add_argument('--build-report', required=True, type=Path,
                        help='verified retained route-a-corecrypto-build-v1 report')
    parser.add_argument('--clang', required=True, type=Path)
    parser.add_argument('--liblto', required=True, type=Path,
                        help='matching LLVM libLTO shared library, isolated from the installed toolchain')
    parser.add_argument('--linker', required=True, type=Path,
                        help='isolated ld64 built with LTO support')
    parser.add_argument('--resource-dir', required=True, type=Path)
    parser.add_argument('--compiler-ir-report', required=True, type=Path)
    parser.add_argument('--compiler-runtime-report', required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=1, choices=range(1, 5))
    parser.add_argument('--memory-mib', type=int, default=6144)
    options = parser.parse_args()
    if not 1024 <= options.memory_mib <= 6144:
        parser.error('--memory-mib must be between 1024 and 6144')
    for name in ('output', 'source', 'sdk', 'prepared_build', 'platform_root', 'build_report', 'clang', 'liblto', 'linker', 'resource_dir',
                 'compiler_ir_report', 'compiler_runtime_report'):
        setattr(options, name, getattr(options, name).resolve())
    if options.output.exists():
        parser.error('--output already exists; retain it and select a new directory')
    for name in ('source', 'sdk', 'prepared_build', 'platform_root', 'resource_dir'):
        if not getattr(options, name).is_dir():
            parser.error('--' + name.replace('_', '-') + ' is not a directory')
    if ((options.prepared_build / '.cache/fakeroot').resolve() != options.sdk
            or (options.prepared_build / '.cache/xnu-work').resolve() != options.source):
        parser.error('source and SDK must match the retained prepared-build used for support archives')
    compiler_sha = qualified_compiler(options.clang, options.compiler_ir_report,
                                      options.compiler_runtime_report)
    liblto_sha = file_hash(options.liblto)
    linker_sha = file_hash(options.linker)
    report = json.loads(options.build_report.read_bytes())
    if not (report.get('schema') == 'route-a-corecrypto-build-v1'
            and report.get('build_verified') is True
            and report.get('input_recheck', {}).get('unchanged') is True):
        raise ValueError('a verified retained kernel build is required')
    links = [c for c in report['commands'] if '-filelist' in c.get('argv', [])]
    if len(links) != 1 or links[0].get('exit') != 0:
        raise ValueError('the retained report must contain one successful kernel link')
    repository = Path(__file__).resolve().parent.parent
    builder_source = repository / 'scripts/build_route_a_fileset_reference.py'
    archive_builder_source = repository / 'scripts/build_route_a_arm64e_archives.py'
    profile_manifest = json.loads((repository / 'upstream/route-a-arm64e-reference.json').read_bytes())
    profile_files = profile_manifest['comparison_patches']
    for record in profile_files:
        if file_hash(repository / record['path']) != record['sha256']:
            raise ValueError('comparison patch identity does not match its manifest')
    export_audit = profile_manifest['export_audit']
    if file_hash(repository / export_audit['path']) != export_audit['sha256']:
        raise ValueError('comparison export audit does not match its manifest')
    tree = options.output
    tree.mkdir(parents=True, exist_ok=False)
    cache = tree / '.cache'
    cache.mkdir()
    (cache / 'xnu-work').symlink_to(options.source, target_is_directory=True)
    (cache / 'fakeroot').symlink_to(options.sdk, target_is_directory=True)
    builder = tree / 'builder.py'
    shutil.copyfile(builder_source, builder)
    archive_builder = tree / 'archive-builder.py'
    shutil.copyfile(archive_builder_source, archive_builder)
    export_path = tree / 'export-audit.json'
    shutil.copyfile(repository / export_audit['path'], export_path)
    profile = tree / 'profile'
    profile.mkdir()
    for record in profile_files:
        shutil.copyfile(repository / record['path'], profile / Path(record['path']).name)
    env = dict(os.environ, **links[0]['environment'])
    flags = ('-march=armv8.5-a -fptrauth-function-pointer-type-discrimination '
             '-mllvm -disable-atexit-based-global-dtor-lowering '
             '-D__ARM_ARCH_8_2__=1 -D__ARM_ARCH_8_3__=1 '
             '-D__ARM_ARCH_8_4__=1 -D__ARM_ARCH_8_5__=1 '
             '-resource-dir ' + str(options.resource_dir))
    overrides = dict(CROSS_CLANG=str(options.clang), DARWIN_TRIPLE='arm64e-apple-ios27.0',
                     CROSS_EXTRA_FLAGS=flags, UNIXNU_IOS_VERSION='27.0',
                     UNIXNU_XNU_TARGET='ios',
                     UNIXNU_XNU_DARWIN='27.0.0', UNIXNU_XNU_VERSION='12377.121.6',
                     UNIXNU_AUTHENTICATED_NULL_COMPILER_SHA256=compiler_sha,
                     LIBLTO=str(options.liblto), UNIXNU_LIBLTO_SHA256=liblto_sha,
                     UNIXNU_REFERENCE_LD=str(options.linker),
                     UNIXNU_REFERENCE_LD_SHA256=linker_sha,
                     TMPDIR=str(tree))
    env.update(overrides)
    argv = [sys.executable, '-u', str(builder), '--tree', str(tree), '--lto',
            '--jobs', str(options.jobs), '--memory-mib', str(options.memory_mib),
            '--build-report', str(options.build_report),
            '--reference-profile-dir', str(profile), '--reference-exports', str(export_path)]
    compile_argv = argv + ['--compile-only']
    record = dict(argv=compile_argv, env_overrides=overrides, builder_sha256=file_hash(builder),
                  archive_builder_sha256=file_hash(archive_builder), export_audit=export_audit,
                  semantics_report_sha256=file_hash(options.compiler_ir_report),
                  runtime_report_sha256=file_hash(options.compiler_runtime_report),
                  comparison_patches=profile_files, started=time.time(),
                  purpose='Nonexecuting arm64e ARMv8.5 RELEASE LTO symbol/layout reference',
                  phases=[], kernel_execution_supported=False, provider_conversion=False)
    (tree / 'command.json').write_text(json.dumps(record, indent=2) + '\n')
    check_lto(tree, env, options.liblto, options.linker)
    print('comparison log:', tree / 'build.log', flush=True)
    def run_phase(name, command):
        phase = dict(name=name, argv=command, started=time.time())
        with (tree / 'build.log').open('a') as log:
            completed = subprocess.run(command, env=env, stdout=log, stderr=subprocess.STDOUT)
        phase.update(exit=completed.returncode, finished=time.time())
        record['phases'].append(phase)
        (tree / 'command.json').write_text(json.dumps(record, indent=2) + '\n')
        return completed

    completed = run_phase('source-and-lto', compile_argv)
    if completed.returncode == 0:
        stage = json.loads((tree / 'build/xnu/fileset-reference/compile-stage.json').read_bytes())
        archive_argv = [sys.executable, '-u', str(archive_builder),
                       '--output', str(tree / 'archives'), '--build-report', str(options.build_report),
                       '--prepared-build', str(options.prepared_build), '--platform-root', str(options.platform_root),
                       '--clang', str(options.clang), '--compiler-sha256', compiler_sha,
                       '--resource-dir', str(options.resource_dir),
                       '--kernel-cxx-recipe', stage['kernel_cxx_recipe'], '--lto-object', stage['lto_object']]
        completed = run_phase('real-arm64e-archives', archive_argv)
        if completed.returncode == 0:
            completed = run_phase('final-link', argv + ['--archives-report', str(tree / 'archives/result.json')])
    result = dict(exit=completed.returncode, finished=time.time(),
                  compiler_unchanged=file_hash(options.clang) == compiler_sha,
                  liblto_unchanged=file_hash(options.liblto) == liblto_sha,
                  linker_unchanged=file_hash(options.linker) == linker_sha,
                  kernel=None, non_executable=True, runtime_kernel_executed=False,
                  runtime_validation_inherited=False, provider_conversion=False,
                  phases=[dict(name=p['name'], exit=p['exit']) for p in record['phases']])
    final = tree / 'build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf'
    if final.is_file():
        result['kernel'] = dict(path=str(final), sha256=file_hash(final),
                                size=final.stat().st_size)
    (tree / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
    if not all(result[k] for k in ('compiler_unchanged', 'liblto_unchanged', 'linker_unchanged')):
        raise SystemExit('compiler, libLTO, or linker changed during comparison build')
    raise SystemExit(completed.returncode)


if __name__ == '__main__':
    main()
