#!/usr/bin/env python3
"""Compile real arm64e comparison archives; preserve all ordinary-arm64 inputs.

The CoreCrypto commands come from the verified retained build. Profiling and
firehose use the prepared source recipes. Platform C++ uses this comparison
kernel's actual RELEASE compile command. No ABI header rewriting or symbol stubs
are permitted. This result has no inherited runtime validation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import time


TARGET = 'arm64e-apple-ios27.0'
CORECRYPTO_REVISION = '11fba65b12d8830630e248dfa8344caf8b065f26'


def file_hash(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def dependencies(path, cwd):
    text = Path(path).read_text().replace('\\\n', ' ')
    names = shlex.split(text.split(':', 1)[1])
    return {str((Path(name) if Path(name).is_absolute() else Path(cwd) / name).resolve())
            for name in names}


def macho_identity(path):
    with Path(path).open('rb') as stream:
        identity = struct.unpack('<III', stream.read(12))
    if identity[0] != 0xFEEDFACF or identity[1:] != (0x100000C, 0x80000002):
        raise ValueError('expected native arm64e Mach-O object: ' + str(path))
    return identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'build-report', 'prepared-build', 'platform-root',
                 'clang', 'resource-dir', 'kernel-cxx-recipe', 'lto-object'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--compiler-sha256', required=True)
    options = parser.parse_args()
    for name, value in vars(options).items():
        if isinstance(value, Path):
            setattr(options, name, value.resolve())
    out, cc = options.output, options.clang
    if out.exists():
        parser.error('--output already exists; preserve the previous attempt')
    if file_hash(cc) != options.compiler_sha256:
        raise ValueError('qualified compiler identity does not match')
    expected_macho = macho_identity(options.lto_object)
    report = json.loads(options.build_report.read_bytes())
    if not (report.get('schema') == 'route-a-corecrypto-build-v1'
            and report.get('build_verified') is True
            and report.get('input_recheck', {}).get('unchanged') is True
            and report.get('source_revision') == CORECRYPTO_REVISION):
        raise ValueError('a verified build of the pinned CoreCrypto source is required')
    ordinary = report['archive']
    if file_hash(ordinary['path']) != ordinary['sha256']:
        raise ValueError('retained ordinary-arm64 CoreCrypto archive changed')
    archivers = [c for c in report['commands']
                 if c['argv'][:2] == ['/usr/bin/llvm-ar', 'rcsD']]
    if len(archivers) != 1:
        raise ValueError('expected one retained deterministic archive command')
    members = archivers[0]['argv'][3:]
    compiles = {c['argv'][c['argv'].index('-o') + 1]: c
                for c in report['commands'] if '-c' in c['argv'] and '-o' in c['argv']}
    if len(members) != 529 or len(set(Path(p).name for p in members)) != len(members):
        raise ValueError('pinned CoreCrypto archive membership does not match')
    commands = [compiles[p] for p in members]
    identities = {r['path']: r for r in report['inputs']}
    resolved = {str(Path(p).resolve()): rec for p, rec in identities.items()}
    source_closure = set()
    for command in commands:
        args = command['argv']
        source_closure.update(dependencies(args[args.index('-MF') + 1], command['cwd']))
    expected = {}
    for path in sorted(source_closure):
        item = identities.get(path) or resolved.get(path)
        if not item or Path(path).stat().st_size != item['size'] or file_hash(path) != item['sha256']:
            raise ValueError('retained CoreCrypto dependency is not verified: ' + path)
        expected[path] = item['sha256']
    kb, platform = options.prepared_build, options.platform_root
    sdk = kb / '.cache/fakeroot'
    platform_config = json.loads((platform / 'inputs/platform-config.json').read_bytes())
    pins = {'ArmCpu': '5f3702697ed80fd2e98594de1af7e32b4b77b08b',
            'ArmDTPlatform': '417ff95d6a6e8607ddea9309ec45c3bfd4a67c60'}
    platform_inputs = {}
    if {c['name'] for c in platform_config['components']} != set(pins):
        raise ValueError('platform component set changed')
    for component in platform_config['components']:
        if component.get('commit') != pins[component['name']]:
            raise ValueError('platform revision does not match the fixed comparison pin')
        # The retained manifest binds every public source/header by Git blob ID.
        # The concrete revision is additionally recorded by the enclosing build.
        for entry in component['files']:
            path = platform / 'sources' / component['name'] / entry['path']
            raw = path.read_bytes()
            blob = hashlib.sha1(('blob ' + str(len(raw)) + '\0').encode() + raw).hexdigest()
            if blob != entry['git_blob']:
                raise ValueError('platform source does not match its retained blob: ' + str(path))
            platform_inputs[str(path)] = file_hash(path)
    originals = [sdk / 'usr/local/lib/kernel/libcc_kext.a',
                 sdk / 'usr/local/lib/kernel/libfirehose_kernel.a',
                 *(platform / name / ('lib' + name + '.a') for name in pins),
                 Path(ordinary['path'])]
    original_hashes = {str(path): file_hash(path) for path in originals}
    recipe_hash = file_hash(options.kernel_cxx_recipe)
    cxx = json.loads(options.kernel_cxx_recipe.read_text().strip().rstrip(','))
    if not (cxx['arguments'][0] == str(cc)
            and '-fptrauth-function-pointer-type-discrimination' in cxx['arguments']
            and 'RELEASE' in cxx['arguments'] and 'DEVELOPMENT' not in cxx['arguments']):
        raise ValueError('platform compilation must use this qualified RELEASE kernel recipe')
    out.mkdir(parents=True, exist_ok=False)
    for name in ('objects', 'logs', 'tmp'):
        (out / name).mkdir()
    input_record = dict(build_report=str(options.build_report),
                        build_report_sha256=file_hash(options.build_report),
                        compiler_sha256=options.compiler_sha256,
                        target=TARGET, march='armv8.5-a',
                        platform_manifest_sha256=file_hash(platform / 'inputs/platform-config.json'),
                        platform_source_pins=pins, platform_inputs=platform_inputs,
                        original_archives=original_hashes,
                        kernel_cxx_recipe=str(options.kernel_cxx_recipe),
                        kernel_cxx_recipe_sha256=recipe_hash,
                        lto_object_sha256=file_hash(options.lto_object),
                        source_revision=CORECRYPTO_REVISION,
                        runtime_validation_inherited=False)
    (out / 'inputs.json').write_text(json.dumps(input_record, indent=2) + '\n')
    (out / 'input-dependencies.json').write_text(json.dumps(expected, indent=2) + '\n')
    env = dict(LANG='C', LC_ALL='C', PATH='/bin:/usr/bin', SOURCE_DATE_EPOCH='1700000000',
               TZ='UTC', ZERO_AR_DATE='1', TMPDIR=str(out / 'tmp'))
    output_dependencies = set()
    dependency_bindings = {}
    object_count = 0

    def run(argv, name, cwd=out, environment=env):
        argv = list(map(str, argv))
        started = time.time()
        log = out / 'logs' / name
        with log.open('w') as stream:
            result = subprocess.run(argv, cwd=cwd, env=environment,
                                    stdout=stream, stderr=subprocess.STDOUT)
        item = dict(argv=argv, cwd=str(cwd), exit=result.returncode,
                    elapsed=time.time() - started, log=str(log))
        with (out / 'commands.jsonl').open('a') as stream:
            stream.write(json.dumps(item) + '\n')
        if result.returncode:
            (out / 'result.json').write_text(json.dumps(dict(
                status='compile-failed', command=item, non_executable=True,
                runtime_kernel_executed=False, runtime_validation_inherited=False), indent=2) + '\n')
            raise SystemExit(f'archive build failed; see {log}')

    def bind_dependencies(argv, name, cwd, environment):
        """Run this command's preprocessor before compilation and bind its inputs."""
        scan, index = [], 0
        paired = ('-o', '-MF', '-MT', '-MQ', '-MJ', '-serialize-diagnostics')
        while index < len(argv):
            argument = str(argv[index])
            if argument in paired:
                index += 2
                continue
            if argument not in ('-c', '-MD', '-MMD', '-MP'):
                scan.append(argument)
            index += 1
        dep = out / 'logs' / (name + '.before.d')
        scan += ['-M', '-MF', str(dep), '-MT', name, '-Wno-unused-command-line-argument']
        run(scan, name + '.dependencies.log', cwd, environment)
        closure = dependencies(dep, cwd)
        for path in sorted(closure):
            digest = file_hash(path)
            known = identities.get(path) or resolved.get(path)
            if known and digest != known['sha256']:
                raise ValueError('pre-scan dependency differs from retained report: ' + path)
            if path in dependency_bindings and dependency_bindings[path] != digest:
                raise ValueError('dependency changed before a later compilation: ' + path)
            dependency_bindings[path] = digest
        return closure

    def accept_object(path, dep, cwd, bound_closure):
        nonlocal object_count
        if macho_identity(path) != expected_macho:
            raise ValueError('archive object ABI does not match kernel LTO object')
        actual_closure = dependencies(dep, cwd)
        if actual_closure != bound_closure:
            raise ValueError('compilation dependencies differ from pre-scan for ' + str(path))
        if not all(file_hash(p) == dependency_bindings[p] for p in actual_closure):
            raise ValueError('dependency changed during compilation of ' + str(path))
        output_dependencies.update(actual_closure)
        object_count += 1
        (out / 'progress.json').write_text(json.dumps(dict(
            compiled_translation_units=object_count, total=538,
            latest_object=str(path), cpu_subtype=hex(expected_macho[2])), indent=2) + '\n')
        if object_count % 25 == 0:
            print('comparison archive objects:', object_count, '/ 538', flush=True)

    new_members = []
    for index, command in enumerate(commands):
        args = list(command['argv'])
        dest = out / 'objects' / Path(args[args.index('-o') + 1]).name
        dep = out / 'logs' / f'corecrypto-{index:03}.d'
        args[0] = str(cc)
        args[args.index('-o') + 1] = str(dest)
        args[args.index('-MF') + 1] = str(dep)
        for flag in ('-MT', '-MQ', '-MJ', '-serialize-diagnostics'):
            if flag in args:
                at = args.index(flag) + 1
                args[at] = str(dest if flag in ('-MT', '-MQ') else out / 'logs' / Path(args[at]).name)
        targets = 0
        for at, arg in enumerate(args):
            if arg.startswith('--target='):
                if arg != '--target=arm64-apple-ios27.0':
                    raise ValueError('unexpected retained CoreCrypto target')
                args[at] = '--target=' + TARGET
                targets += 1
            if arg == '-arch':
                if args[at + 1] != 'arm64':
                    raise ValueError('unexpected retained architecture')
                args[at + 1] = 'arm64e'
            if arg == '-mcpu=generic':
                args[at] = '-march=armv8.5-a'
        if targets != 1:
            raise ValueError('missing unique retained compiler target')
        args += ['-fptrauth-function-pointer-type-discrimination', '-resource-dir', str(options.resource_dir)]
        environment = dict(command['environment'], TMPDIR=str(out / 'tmp'))
        bound = bind_dependencies(args, f'corecrypto-{index:03}', command['cwd'], environment)
        run(args, f'corecrypto-{index:03}.log', command['cwd'],
            environment)
        accept_object(dest, dep, command['cwd'], bound)
        new_members.append(dest)

    def archive(filename, members):
        path = out / filename
        run(['/usr/bin/llvm-ar', 'rcsD', path, *members], filename + '.log')
        return dict(path=str(path), sha256=file_hash(path), size=path.stat().st_size,
                    objects=len(members))

    archives = {'corecrypto': archive('libcorecrypto_kernel_noasm.a', new_members)}
    common = [str(cc), '--no-default-config', '--target=' + TARGET, '-march=armv8.5-a',
              '-fptrauth-function-pointer-type-discrimination', '-resource-dir', str(options.resource_dir)]

    def compile_object(args, name, cwd=out):
        dest, dep = out / 'objects' / (name + '.o'), out / 'logs' / (name + '.d')
        args = list(map(str, args)) + ['-MD', '-MF', str(dep), '-MT', str(dest), '-c', '-o', str(dest)]
        bound = bind_dependencies(args, name, cwd, env)
        run(args, name + '.log', cwd)
        accept_object(dest, dep, cwd, bound)
        return dest

    rt = kb / '.cache/linux/llvm-project/compiler-rt'
    libc = kb / '.cache/linux/Libc/include'
    profile_objects = []
    for name in ('InstrProfiling', 'InstrProfilingBuffer', 'InstrProfilingPlatformDarwin',
                 'InstrProfilingWriter', 'InstrProfilingInternal', 'InstrProfilingVersionVar'):
        args = common + ['-isysroot', str(sdk), '-mkernel', '-DKERNEL_USE', '-O3', '-fPIC', '-w',
                         '-I', str(rt / 'include'), '-I', str(sdk / 'System/Library/Frameworks/Kernel.framework/Headers'),
                         '-idirafter', str(libc), '-idirafter', str(kb / '.cache/xnu-work/libsyscall/wrappers'),
                         str(rt / f'lib/profile/{name}.c')]
        profile_objects.append(compile_object(args, name))
    archives['libcc_kext'] = archive('libcc_kext.a', profile_objects)
    dispatch = kb / '.cache/libdispatch-work'
    args = common + ['-std=gnu11', '-Os', '-g', '-mkernel', '-nostdinc', '-Wno-packed', '-DKERNEL=1',
                     '-DDISPATCH_USE_DTRACE=0', '-DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1',
                     '-DOS_ATOMIC_CONFIG_STARVATION_FREE_ONLY=0']
    for path in (dispatch, sdk / 'System/Library/Frameworks/Kernel.framework/PrivateHeaders',
                 sdk / 'System/Library/Frameworks/Kernel.framework/Headers', sdk / 'usr/local/include/os',
                 sdk / 'usr/local/include/firehose', sdk / 'usr/include', sdk / 'usr/local/include',
                 kb / '.cache/xnu-work/EXTERNAL_HEADERS'):
        args += ['-I', str(path)]
    args.append(str(dispatch / 'src/firehose/firehose_buffer.c'))
    archives['firehose'] = archive('libfirehose_kernel.a', [compile_object(args, 'firehose_buffer')])
    for name in pins:
        src = platform / 'sources' / name / (name + '.cpp')
        args, old, index = [], cxx['arguments'], 0
        while index < len(old):
            arg = old[index]
            if arg in ('-o', '-MF', '-MT', '-MQ', '-MJ', '-serialize-diagnostics'):
                index += 2
                continue
            if arg in ('-c', '-MD', '-MMD', '-MP') or arg.startswith('-flto'):
                index += 1
                continue
            args.append(str(src) if arg == cxx['file'] else arg)
            index += 1
        args.append('-fno-lto')
        archives[name] = archive('lib' + name + '.a', [compile_object(args, name, Path(cxx['directory']))])
    all_dependencies = {}
    for path in sorted(output_dependencies):
        known = identities.get(path) or resolved.get(path)
        digest = file_hash(path)
        if known and digest != known['sha256']:
            raise ValueError('compiled dependency differs from retained report: ' + path)
        all_dependencies[path] = digest
    (out / 'output-dependencies.json').write_text(json.dumps(all_dependencies, indent=2) + '\n')
    (out / 'dependencies-before-compile.json').write_text(json.dumps(dependency_bindings, indent=2) + '\n')
    if set(dependency_bindings) != output_dependencies:
        raise ValueError('pre-scan and compiled dependency inventories differ')
    for records in (expected, original_hashes, platform_inputs, dependency_bindings):
        if not all(file_hash(path) == digest for path, digest in records.items()):
            raise ValueError('archive source/dependency/ordinary input changed during compilation')
    if file_hash(cc) != options.compiler_sha256 or file_hash(options.kernel_cxx_recipe) != recipe_hash:
        raise ValueError('compiler or RELEASE C++ recipe changed during compilation')
    result = dict(schema='route-a-arm64e-comparison-archives-v1', status='passed',
                  target=TARGET, cpu_type=hex(expected_macho[1]), cpu_subtype=hex(expected_macho[2]),
                  compiler_sha256=options.compiler_sha256, archives=archives,
                  compiled_translation_units=object_count, original_archives_unchanged=True,
                  input_dependencies_unchanged=True, platform_inputs_unchanged=True,
                  dependency_validation='Each exact target command is dependency-scanned and hashed before compilation; '
                                        'actual dependency sets and content are checked after compilation and at the end.',
                  precompile_dependency_count=len(dependency_bindings),
                  precompile_dependencies_sha256=file_hash(out / 'dependencies-before-compile.json'),
                  source_revision=CORECRYPTO_REVISION, non_executable=True,
                  runtime_kernel_executed=False, runtime_validation_inherited=False,
                  input_record_sha256=file_hash(out / 'inputs.json'),
                  output_dependencies_sha256=file_hash(out / 'output-dependencies.json'),
                  finished=time.time())
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
