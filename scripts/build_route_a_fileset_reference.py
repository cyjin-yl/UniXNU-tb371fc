#!/usr/bin/env python3
# Copyright (c) 2026, UniXNU contributors. All rights reserved.
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a symbol-bearing RELEASE comparison kernel in an isolated output tree.

Adapted from UniXNU/UniXNU@fdf81eaa832ce5c850d3c53c698407aa722a4653,
scripts/build-fileset-release-reference.py. This image is only a naming reference;
it is never a runtime candidate. Local adaptations bound jobs and use the actual
verified ordinary-kernel source recipes to build matching arm64e archives.
"""
import json
import os
import re
import shutil
import hashlib
import argparse
import platform
from pathlib import Path
import subprocess

REFERENCE_PATCHES = (
    ('xnu-reference-native-pac-keys.patch',
     '5e7f64e85621c9bbe00950dabce10d4bd04a7030400733cd563c40b6daa0a7d4'),
    ('xnu-reference-native-pac-arm64-user-jop.patch',
     '09904a9e97a5f5885bb65a7adcb087aea133d1308f5f10da386c729973fef8e2'),
    ('route-a-kernel-sleep-callback-12377.patch',
     'e241b720a828d307daba0cd57fc956515641a19867e723a58d54295a98fdb760'),
)


def file_hash(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tree_hash(path):
    """Hash inputs by content; follow SDK header-directory links as the compiler does."""
    if not path.is_dir():
        raise FileNotFoundError(path)
    digest = hashlib.sha256()
    for directory, dirs, files in os.walk(path, followlinks=True):
        dirs[:] = sorted(d for d in dirs if d != '.git')
        for name in sorted(files):
            item = Path(directory) / name
            digest.update(str(item.relative_to(path)).encode() + b'\0')
            digest.update(file_hash(item).encode() + b'\0')
    return digest.hexdigest()


def reusable(final, record, inputs):
    try:
        saved = json.loads(record.read_text())
        return saved['inputs'] == inputs and saved['sha256'] == file_hash(final)
    except (OSError, ValueError, KeyError):
        return False


def linked_objects(directory, lto):
    if lto:
        # XNU splits the final link into non-LTO objects and the code generated
        # by its intermediate LTO link. There is no link.filelist in this mode.
        objects = (directory / 'nonltolink.filelist').read_text().splitlines()
        generated = directory / 'justlto.o'
        objects += [str(p) for p in sorted(generated.glob('*.o'))] if generated.is_dir() else [str(generated)]
    else:
        objects = (directory / 'link.filelist').read_text().splitlines()
        objects += [str(directory / name) for name in
                    ('version.o', 'lastkerneldataconst.o', 'lastkernelconstructor.o')
                    if (directory / name).is_file()]
    return [str(Path(name) if Path(name).is_absolute() else directory / name)
            for name in objects if name.strip()]


def require_link_phase(directory, lto, returncode, build_log, log_path):
    """Only repair comparison-link exports after compilation reached the link."""
    errors = re.findall(r'^.*:\d+:\d+: (?:fatal )?error:.*$', build_log, re.M)
    filelist = directory / ('nonltolink.filelist' if lto else 'link.filelist')
    if errors or not filelist.is_file():
        detail = '\n'.join(errors[:5]) or f'Link input list was not generated: {filelist}'
        raise SystemExit(f'RELEASE reference compilation failed ({returncode}); log {log_path}\n{detail}')
    if lto:
        generated = directory / 'justlto.o'
        candidates = list(generated.glob('*.o')) if generated.is_dir() else [generated]
        ready = bool(candidates)
        for candidate in candidates:
            if not candidate.is_file() or candidate.stat().st_size < 32:
                ready = False
                break
            with candidate.open('rb') as stream:
                ready = ready and stream.read(4) == bytes.fromhex('cffaedfe')
        if not ready:
            raise SystemExit(f'RELEASE LTO did not produce {generated}; log {log_path}. '
                             'Check that ld64 loads the matching libLTO before repairing exports.')


def target_define(target):
    if target != 'ios':
        raise SystemExit('this comparison profile requires UNIXNU_XNU_TARGET=ios')
    return '-DXNU_TARGET_OS_IOS'


def object_identities(directory):
    identities = {}
    for filename in ('ltolink.filelist', 'nonltolink.filelist'):
        filelist = directory / filename
        identities[str(filelist)] = file_hash(filelist)
        for name in filelist.read_text().splitlines():
            if name.strip():
                path = Path(name) if Path(name).is_absolute() else directory / name
                identities[str(path)] = file_hash(path)
    return identities


def comparison_archives(path, compiler_sha):
    record = json.loads(path.read_bytes())
    if not (record.get('schema') == 'route-a-arm64e-comparison-archives-v1'
            and record.get('status') == 'passed'
            and record.get('target') == 'arm64e-apple-ios27.0'
            and record.get('cpu_subtype') == '0x80000002'
            and record.get('compiler_sha256') == compiler_sha
            and record.get('compiled_translation_units') == 538
            and record.get('original_archives_unchanged') is True
            and record.get('input_dependencies_unchanged') is True
            and record.get('precompile_dependency_count', 0) > 0
            and record.get('precompile_dependencies_sha256')
            and record.get('non_executable') is True
            and record.get('runtime_kernel_executed') is False
            and record.get('runtime_validation_inherited') is False):
        raise ValueError('matching nonexecuting comparison archives are required')
    before_path = path.parent / 'dependencies-before-compile.json'
    after_path = path.parent / 'output-dependencies.json'
    if (file_hash(before_path) != record['precompile_dependencies_sha256']
            or file_hash(after_path) != record['output_dependencies_sha256']):
        raise ValueError('comparison dependency proof changed')
    before, after = json.loads(before_path.read_bytes()), json.loads(after_path.read_bytes())
    if before != after or len(before) != record['precompile_dependency_count']:
        raise ValueError('precompile and completed dependency identities differ')
    if set(record['archives']) != {'corecrypto', 'libcc_kext', 'firehose', 'ArmCpu', 'ArmDTPlatform'}:
        raise ValueError('comparison archive set is incomplete')
    for archive in record['archives'].values():
        candidate = Path(archive['path'])
        if candidate.stat().st_size != archive['size'] or file_hash(candidate) != archive['sha256']:
            raise ValueError('comparison archive changed: ' + str(candidate))
    return record


def omit_known_exports(output, objdir, archives, build_log, manifest_path, env):
    """Omit only audited export-only requests; real undefined references stay errors."""
    manifest = json.loads(manifest_path.read_bytes())
    allowed = {entry['symbol']: entry for entry in manifest['symbols']}
    diagnosed, referenced = set(), set()
    for match in re.finditer(r'^  "([^"]+)", referenced from:\n(.*?)(?=^  "|^ld:|^clang:|^make|\Z)',
                             build_log, re.M | re.S):
        symbol, body = match.groups()
        if re.search(r'^\s+.+\bin\s+', body, re.M):
            referenced.add(symbol)
        if '-exported_symbol[s_list] command line option' in body:
            diagnosed.add(symbol)
    objects = linked_objects(objdir, True) + [str(a['path']) for a in archives.values()]
    names, commands = set(), []
    for start in range(0, len(objects), 100):
        argv = ['xcrun', 'nm', '-gUj', *objects[start:start + 100]]
        result = subprocess.run(argv, env=env, capture_output=True, text=True, check=True)
        commands.append(argv)
        names.update(s for s in result.stdout.splitlines() if s.startswith('_') and ' ' not in s)
    defined = output / 'defined-symbols-before-final-link.txt'
    defined.write_text('\n'.join(sorted(names)) + '\n')
    eligible = (diagnosed & set(allowed)) - names - referenced
    omitted = []
    for filename in ('Private.exports', 'Private.arm64.exports'):
        path = output / 'source/config' / filename
        original = path.read_text()
        original_sha = file_hash(path)
        shutil.copyfile(path, output / (filename + '.original'))
        keep = []
        for line_number, line in enumerate(original.splitlines(keepends=True), 1):
            symbol = line.strip()
            if symbol not in eligible:
                keep.append(line)
                continue
            audit = allowed[symbol]
            if audit['export_list'] != 'config/' + filename or audit['original_sha256'] != original_sha:
                raise ValueError('export source differs from the audited configuration: ' + str(path))
            for hit in audit['source_hits']:
                if file_hash(output / 'source' / hit['path']) != hit['sha256']:
                    raise ValueError('export source evidence changed: ' + hit['path'])
            omitted.append(dict(audit, current_line=line_number, absent_from_actual_defined_symbols=True,
                                diagnostic='-exported_symbol[s_list] command line option'))
        path.write_text(''.join(keep))
    if {entry['symbol'] for entry in omitted} != eligible:
        raise ValueError('an audited export request was not found in the private source')
    evidence = dict(non_executable=True, audit_manifest_sha256=file_hash(manifest_path),
                    symbols=omitted, defined_symbols_sha256=file_hash(defined), nm_commands=commands,
                    undefined_policy='default hard error; no dynamic lookup, undefined suppression, or stubs')
    (output / 'omitted-unavailable-forced-exports.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print('omitted', len(omitted), 'audited unavailable forced exports', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree', required=True, type=Path, help='prepared XNU build tree of the OS profile')
    parser.add_argument('--lto', action='store_true', help='enable the RELEASE default link-time optimization')
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--memory-mib', type=int, default=6144,
                        help='memory budget passed to XNU build scheduling, not a container limit change')
    parser.add_argument('--build-report', required=True, type=Path)
    stage = parser.add_mutually_exclusive_group(required=True)
    stage.add_argument('--compile-only', action='store_true',
                       help='stop after genuine source compilation and LTO; retain the failed initial link')
    stage.add_argument('--archives-report', type=Path,
                       help='resume the exact compiled stage with matching, freshly built arm64e archives')
    parser.add_argument('--reference-exports', required=True, type=Path)
    parser.add_argument('--reference-profile-dir', type=Path,
                        default=Path(__file__).resolve().parent.parent / 'patches')
    options = parser.parse_args()
    if not options.lto:
        parser.error('the qualified arm64e comparison requires --lto')
    if not 1 <= options.jobs <= 4:
        parser.error('--jobs must be between 1 and 4')
    if not 1024 <= options.memory_mib <= 6144:
        parser.error('--memory-mib must be between 1024 and 6144')
    mode = 'lto' if options.lto else 'snapshot'
    root = options.tree.resolve()
    build_root = root / 'build/xnu/fileset-reference'
    final = build_root / 'mach.release.bcm2837.unstripped.noctf'
    cache_record = final.with_suffix('.json')
    sdk = root / '.cache/fakeroot'
    target = os.environ.get('UNIXNU_XNU_TARGET', 'ios')
    deployment = target_define(target)
    host_args, host_env = [], {}
    if platform.system() == 'Linux':
        # Same host adaptation as fixed UniXNU build-xnu-4k-baseline.sh.
        # The source/SDK were already prepared; only this private make receives
        # these overrides. Never use the host's RAM/CPU count for a cgroup job.
        prefix = Path(os.environ['CLT_PREFIX'])
        host_env = dict(PLATFORM='iPhoneOS', HOST_CC=str(prefix / 'bin/xnu-host-cc'),
                        MIGCOM=str(prefix / 'libexec/migcom'), HOST_OS_VERSION='0',
                        IIG=str(Path(os.environ['XCTOOLCHAIN_PREFIX']) / 'bin/iig'),
                        XNU_TOOLCHAIN_BIN=str(prefix / 'bin') + ' ' +
                        str(Path(os.environ['XCTOOLCHAIN_PREFIX']) / 'bin'),
                        UNIXNU_SDKROOT=str(sdk),
                        UNIXNU_SDK_VERSION=os.environ.get('UNIXNU_IOS_VERSION', '27.0'))
        for name in ('HOST_CC', 'MIGCOM', 'IIG'):
            if not Path(host_env[name]).is_file():
                raise FileNotFoundError(host_env[name])
        host_args = ['TIGHTBEAMC=tightbeamc-not-supported', 'BUILD_DSYM=0',
                     f'MEMORY_SIZE={options.memory_mib * 1024 * 1024}',
                     f'SYSCTL_HW_PHYSICALCPU={options.jobs}', f'SYSCTL_HW_LOGICALCPU={options.jobs}',
                     'KERNEL_BUILDS_IN_PARALLEL=1',
                     f'LD_KERNEL_LIBS={sdk}/usr/local/lib/kernel/libcc_kext.a']
    source_report = json.loads(options.build_report.read_bytes())
    if not (source_report.get('schema') == 'route-a-corecrypto-build-v1' and
            source_report.get('build_verified') and source_report.get('input_recheck', {}).get('unchanged')):
        raise ValueError('reference requires a verified retained kernel build')
    commands = [c for c in source_report['commands'] if '-filelist' in c.get('argv', [])]
    if len(commands) != 1 or commands[0].get('exit') != 0:
        raise ValueError('reference has no unique successful retained link')
    link = commands[0]['argv']
    archives = [Path(arg) for arg in link if arg.endswith('.a') and
                not arg.startswith('-') and Path(arg).name != 'libcc_kext.a']
    forced = [Path(arg.removeprefix('-Wl,-force_load,')) for arg in link
              if arg.startswith('-Wl,-force_load,')]
    identities = {entry['path']: entry for entry in source_report['inputs']}
    identities[source_report['archive']['path']] = source_report['archive']
    if not archives or not forced:
        raise ValueError('reference retained build lacks archives')
    for archive in archives + forced:
        record = identities.get(str(archive))
        if not record or archive.stat().st_size != record['size'] or file_hash(archive) != record['sha256']:
            raise ValueError('reference archive changed: ' + str(archive))
    profile = []
    for name, expected in REFERENCE_PATCHES:
        patch = options.reference_profile_dir.resolve() / name
        if file_hash(patch) != expected:
            raise ValueError('comparison patch changed: ' + str(patch))
        profile.append({'path': str(patch), 'sha256': expected})
    liblto = None
    if options.lto:
        library = Path(os.environ['LIBLTO']).resolve()
        digest = file_hash(library)
        if digest != os.environ['UNIXNU_LIBLTO_SHA256']:
            raise ValueError('LTO library does not match its bound identity')
        liblto = {'path': str(library), 'sha256': digest}
    linker = Path(os.environ['UNIXNU_REFERENCE_LD']).resolve()
    linker_sha = file_hash(linker)
    if linker_sha != os.environ['UNIXNU_REFERENCE_LD_SHA256']:
        raise ValueError('comparison linker does not match its bound identity')
    # Keep the existing compiler driver and all compile flags. Only ld64 changes.
    host_args.append('LD=$(KC++) -nostdlib --ld-path=' + str(linker))
    inputs = {
        'mode': mode,
        'target': target,
        'script': file_hash(Path(__file__)),
        'source': tree_hash(root / '.cache/xnu-work'),
        'sdk': tree_hash(sdk),
        'archives': {str(p): file_hash(p) for p in archives + forced},
        'source_report': file_hash(options.build_report),
        'comparison_profile': profile,
        'export_audit': file_hash(options.reference_exports),
        'lto_library': liblto,
        'reference_linker': {'path': str(linker), 'sha256': linker_sha},
        'jobs': options.jobs,
        'host_arguments': host_args,
        'host_environment': host_env,
        'host_tools': {name: file_hash(Path(host_env[name])) for name in ('HOST_CC', 'MIGCOM', 'IIG') if name in host_env},
        'versions': {name: os.environ.get(name, default) for name, default in (
            ('UNIXNU_IOS_VERSION', '27.0'), ('UNIXNU_XNU_DARWIN', '27.0.0'),
            ('UNIXNU_XNU_VERSION', '12377.121.6'))},
        'compiler': subprocess.check_output(['xcrun', 'clang', '--version'], text=True),
        'environment': {name: value for name, value in os.environ.items()
                        if name.startswith(('XNU_', 'RC_', 'CCC_', 'CROSS_', 'UNIXNU_')) or
                        name in ('CC', 'CXX', 'LD', 'LIBLTO', 'DARWIN_TRIPLE', 'CLT_PREFIX')},
    }
    archive_record = None
    final_inputs = inputs
    if options.archives_report:
        archive_record = comparison_archives(options.archives_report.resolve(),
                          os.environ['UNIXNU_AUTHENTICATED_NULL_COMPILER_SHA256'])
        final_inputs = dict(inputs, comparison_archives=archive_record,
                            comparison_archives_report_sha256=file_hash(options.archives_report))
    if archive_record and reusable(final, cache_record, final_inputs):
        print(f'reference inputs and digest match ({mode}): {final}')
        return
    # Separate workspaces prevent non-LTO objects and stale patched sources from
    # being reused after a mode, source, SDK, archive or compiler change.
    key = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
    output = build_root / f'{mode}-{key[:16]}'
    output.mkdir(parents=True, exist_ok=True)
    (output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    source = output / 'source'
    if not source.exists():
        shutil.copytree(root/'.cache/xnu-work', source, symlinks=True,
                        ignore=shutil.ignore_patterns('.git'))
        # The shared tree currently has this observation hook at file scope. The
        # reference build disables observation hooks; repair only its private copy.
        sleh = source / 'osfmk/arm64/sleh.c'
        text = sleh.read_text()
        misplaced = '\n\tboot_progress_user_breakpoint(state, esr);\n#if __has_feature(ptrauth_calls)'
        if misplaced in text:
            sleh.write_text(text.replace(misplaced, '\n#if __has_feature(ptrauth_calls)', 1))
        # Only the private, nonexecuting comparison source gets these patches.
        for reference_patch in profile:
            patch = Path(reference_patch['path'])
            if file_hash(patch) != reference_patch['sha256']:
                raise ValueError('comparison patch changed: ' + str(patch))
            subprocess.run(['git', 'apply', '--check', str(patch)], cwd=source, check=True)
            subprocess.run(['git', 'apply', str(patch)], cwd=source, check=True)
        (output / 'comparison-pac-profile.json').write_text(json.dumps({
            'patches': profile, 'kernel_executed': False,
            'provider_conversion': False,
        }, indent=2) + '\n')
        manifest = {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in source.rglob('*') if p.is_file()}
        (output/'source-sha256.json').write_text(json.dumps(manifest,indent=2)+'\n')
    env = dict(os.environ, **host_env, KERNEL_SDKROOT=str(sdk),
               XNU_AVAILABILITY_PL=str(sdk/'usr/local/libexec/availability.pl'))
    flags = '-Wno-reserved-identifier -Wno-pre-c11-compat -Wno-missing-designated-field-initializers -Wno-suggest-override -Wno-unnecessary-virtual-specifier -Wno-suggest-destructor-override -Wno-ms-bitfield-padding -DXNU_NATIVE_PAN=1 -DXNU_SOURCE_CORECRYPTO14=1 -DXNU_BOOT_PROGRESS=0'
    args = ['make','-C',str(source),'build','SDKROOT=iphoneos',
        'ARCH_CONFIGS=ARM64','MACHINE_CONFIGS=BCM2837','KERNEL_CONFIGS=RELEASE',
        'ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e','LARGE_MEMORY_DEFINE=-UARM_LARGE_MEMORY',
        # Preserve PAC pointer metadata for the comparison mapper, which reads
        # LC_DYLD_CHAINED_FIXUPS rather than standalone __thread_starts.
        'XNU_KERNEL_CHAINED_FIXUPS=1',
        'LDFLAGS_KERNEL_ONLY_SUBARCH_arm64e=-Wl,-kernel -Wl,-add_split_seg_info -Wl,-fixup_chains',
        'ARM64_LINK_ADDR=0xfffffff007004000','ARM64_PLKSEG_ADDR=0xfffffff004004000',
        f'DEPLOYMENT_TARGET_FLAGS=-miphoneos-version-min={os.environ.get("UNIXNU_IOS_VERSION", "27.0")} {deployment}',
        f'DEPLOYMENT_LINKER_FLAGS=-Wl,-ios_version_min,{os.environ.get("UNIXNU_IOS_VERSION", "27.0")}',
        f'RC_DARWIN_KERNEL_VERSION={os.environ.get("UNIXNU_XNU_DARWIN", "27.0.0")}',
        f'RC_ProjectSourceVersion={os.environ.get("UNIXNU_XNU_VERSION", "12377.121.6")}',
        f'BUILD_LTO={int(options.lto)}','BOUND_CHECKS=0','BUILD_WERROR=0',f'MAKEJOBS=-j{options.jobs}',
        f'LDFLAGS_KERNEL_LTO=-miphoneos-version-min={inputs["versions"]["UNIXNU_IOS_VERSION"]} -Wl,-mllvm,-inline-threshold=100',
        f'CFLAGS_EXTRA={flags}',
        'copyio.o_CFLAGS_ADD=-march=armv8.1-a','pcb.o_CFLAGS_ADD=-march=armv8.1-a',
        'LD_KERNEL_ARCHIVES='+' '.join([f'-L{sdk}/usr/local/lib/kernel','-lfirehose_kernel',
                                        *map(str,archives),*(f'-Wl,-force_load,{p}' for p in forced)]),
        'XNU_EXTERNAL_KERNEL_ARCHIVES='+' '.join(map(str,archives+forced)),
        f'OBJROOT={output}/{mode}-obj',f'SYMROOT={output}/{mode}-sym',f'DSTROOT={output}/{mode}-dst', *host_args]
    (output/f'{mode}-command.json').write_text(json.dumps(args,indent=2)+'\n')
    stage_path = build_root / 'compile-stage.json'
    objdir = output / f'{mode}-obj/RELEASE_ARM64_BCM2837'
    if options.compile_only:
        with (output/f'{mode}-build.log').open('w') as log:
            result = subprocess.run(args,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
        print('initial comparison link exit', result.returncode, 'log', output/f'{mode}-build.log', flush=True)
    else:
        saved = json.loads(stage_path.read_bytes())
        if saved['inputs'] != inputs or saved['build'] != str(output):
            raise ValueError('resume inputs differ from the completed comparison compile stage')
        for path, digest in saved['objects'].items():
            if file_hash(Path(path)) != digest:
                raise ValueError('compiled comparison object changed: ' + path)
        if file_hash(Path(saved['lto_object'])) != saved['lto_sha256']:
            raise ValueError('completed LTO object changed before archive integration')
        result = subprocess.CompletedProcess(args, saved['initial_link_exit'])
    build_log = (output / f'{mode}-build.log').read_text()
    require_link_phase(objdir, options.lto,
                       result.returncode, build_log, output / f'{mode}-build.log')
    if options.compile_only:
        lto_object = objdir / 'justlto.o'
        cxx_recipe = objdir / 'iokit/RELEASE/IOPlatformExpert.cpo.json'
        if not cxx_recipe.is_file():
            raise ValueError('the RELEASE platform C++ recipe was not produced')
        stage_path.write_text(json.dumps(dict(
            status='source-and-lto-complete', inputs=inputs, build=str(output),
            initial_link_exit=result.returncode, objects=object_identities(objdir),
            lto_object=str(lto_object), lto_sha256=file_hash(lto_object),
            kernel_cxx_recipe=str(cxx_recipe), kernel_cxx_recipe_sha256=file_hash(cxx_recipe),
            non_executable=True, runtime_kernel_executed=False), indent=2) + '\n')
        print('comparison source and LTO complete; build matching archives before final link', flush=True)
        return
    selected = archive_record['archives']
    replacements = {
        'LD_KERNEL_LIBS': selected['libcc_kext']['path'],
        'LD_KERNEL_ARCHIVES': ' '.join((selected['firehose']['path'], selected['corecrypto']['path'],
             '-Wl,-force_load,' + selected['ArmDTPlatform']['path'], '-Wl,-force_load,' + selected['ArmCpu']['path'])),
        'XNU_EXTERNAL_KERNEL_ARCHIVES': ' '.join(item['path'] for item in selected.values()),
    }
    for index, argument in enumerate(args):
        key = argument.split('=', 1)[0]
        if key in replacements:
            args[index] = key + '=' + replacements[key]
    omit_known_exports(output, objdir, selected, build_log, options.reference_exports, env)
    (output / 'final-link-command.json').write_text(json.dumps(args, indent=2) + '\n')
    with (output / 'final-link.log').open('w') as log:
        result = subprocess.run(args, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
    print('RELEASE reference exit', result.returncode, 'log', output / 'final-link.log', flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
    changed = [path for path, digest in saved['objects'].items() if file_hash(Path(path)) != digest]
    if changed:
        raise ValueError('existing kernel objects changed during final link: ' + str(changed))
    comparison_archives(options.archives_report.resolve(), os.environ['UNIXNU_AUTHENTICATED_NULL_COMPILER_SHA256'])
    built = output / f'{mode}-obj/RELEASE_ARM64_BCM2837/mach.release.bcm2837.unstripped'
    temporary = final.with_suffix('.tmp')
    shutil.copyfile(built, temporary)
    os.replace(temporary, final)
    cache_record.write_text(json.dumps({'inputs': final_inputs, 'sha256': file_hash(final),
                                  'build': str(output), 'non_executable': True,
                                  'runtime_kernel_executed': False, 'runtime_validation_inherited': False,
                                  'preexisting_objects_changed': changed}, indent=2) + '\n')
    print('reference', final)


if __name__ == '__main__':
    main()
