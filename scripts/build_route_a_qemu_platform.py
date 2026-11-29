#!/usr/bin/env python3
"""Build the isolated ordinary ARM64 PL011/PL031 platform increment.

Use the actual prepared compile recipes and preceding VM-native link inputs.
--stage-only prepares the exact source overlays and commands without executing
the compiler or linker. Successful linking does not establish guest behavior.
"""
from pathlib import Path
import argparse
import json
import subprocess
import time

import build_route_a_vm_finalize as common

BASELINE_SHA = '717cf996e498a90c7bcbc948648898cfb79aea0ec3730fdd04acf1f415924c5a'
RTC_SHA = '47993b6dfc03847d46f4b23cf8b919cc885cb21153ea14040e88473928ab12e5'
PATCH_SHA = 'd6d3b0a575e07b36d83218105f61a91d38c17c0574e7b8ceec4ed05809f30d6f'
RECIPES = (
    ('IOStartIOKit', 'iokit/DEVELOPMENT/IOStartIOKit.cpo.json',
     'c0fcd0d773007c3ba5fcf2730dfb8cf7d4585ba681f761b642cf1282cf8bf2ea',
     'iokit/Kernel/IOStartIOKit.cpp', '4d3be81524800bf3eb8e3058c98c2dd0524496907d11396d18f0b8094967dcfb',
     '39bd0144c1196b5aee69fedcdad30dd76e959a93b3f9a3f561b09c42a408a9f6'),
    ('IOPlatformExpert', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json',
     'd6cc5213a5aba343dde41bdb3a1ea8c72e91605284af5e10b886bf3af71b3132',
     'iokit/Kernel/IOPlatformExpert.cpp', '2dff047ecfb18cdedcdc6f9f97c8fa6f730e088176598865c586b91545f74a56',
     '5616d97b13a0f8197935a550b4e494f2490b55d4b46a868ac3df719ce1599955'),
    ('pe_serial', 'pexpert/DEVELOPMENT/pe_serial.o.json',
     '70e7c946787f91ab40e5bae7a70df150b5c1e6e9fcce046660a83f5d76b49460',
     'pexpert/arm/pe_serial.c', 'e603267e9b6948f8eedd59afb199d38a33621e44e91ba7a39f7aa42986cbd6b2',
     '09784ccfe033ea0ea9e2d8ca9e9a21fb3a52d3815e3b4215a78071b75f269052'),
    ('IORTC', 'iokit/DEVELOPMENT/IORTC.cpo.json',
     '00d2c3037d2737d086a19f34199f50d1fc8425beb70e2ad5b69833180f03ed3f',
     'iokit/Kernel/IORTC.cpp', None,
     'e3790b990c68ea8b07383adad383df9b15fd3a4f0b39f374bb9f68e6b973a688'),
)


def prepared_root(source, relative):
    source = Path(source).resolve(strict=True)
    suffix = Path(relative).parts
    common.require(source.parts[-len(suffix):] == suffix, 'recipe source has the wrong prepared-tree path')
    return source.parents[len(suffix) - 1]


def output_directory(candidate, prepared, repository, input_paths):
    requested = Path(candidate).absolute()
    common.require(not requested.exists() and not requested.is_symlink(), 'refusing to reuse an output directory')
    output = requested.resolve()
    protected = {Path(prepared).resolve(strict=True), Path(repository).resolve(strict=True)}
    protected.update(Path(p).resolve(strict=True).parent for p in input_paths)
    common.require(not any(output.is_relative_to(root) or requested.is_relative_to(root) for root in protected),
                   'output must be outside prepared sources, repository and baseline input directories')
    common.require(not output.exists(), 'refusing to reuse an output directory')
    common.require(not any(p.is_symlink() and not p.exists() for p in requested.parents),
                   'output has a dangling symlink parent')
    return output


def command_record(argv, cwd, label):
    return dict(label=label, argv=argv, cwd=cwd)


def execute(command, output, environment=None):
    label = command['label']
    with (output / (label + '.stdout')).open('wb') as stdout, (output / (label + '.stderr')).open('wb') as stderr:
        process = subprocess.run(command['argv'], cwd=command['cwd'], env=environment,
                                 stdout=stdout, stderr=stderr, timeout=300)
    command['exit_code'] = process.returncode
    common.require(process.returncode == 0, label + ' failed; inspect preserved logs')


def link_inputs(argv, lines):
    paths = set(lines)
    for item in argv:
        if item.startswith(('-Wl,-force_load,', '-Wl,-alias_list,')):
            paths.add(item.split(',', 2)[2])
        elif item.startswith('-Wl,-sectcreate,') and not item.endswith(',/dev/null'):
            paths.add(item.split(',', 4)[4])
        elif not item.startswith('-') and item.endswith(('.o', '.a', '.exp', '.plist')):
            paths.add(item)
    libraries = [Path(item[2:]) for item in argv if item.startswith('-L')]
    for item in argv:
        if item.startswith('-l') and len(item) > 2:
            found = next((p / ('lib' + item[2:] + '.a') for p in libraries
                          if (p / ('lib' + item[2:] + '.a')).is_file()), None)
            common.require(found is not None, 'unresolved explicit static library: ' + item)
            paths.add(str(found))
    paths.add(argv[0])
    return sorted(paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('compile-root', 'baseline-native', 'filelist', 'link-recipe', 'link-environment', 'output'):
        parser.add_argument('--' + option, required=True, type=Path)
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    repository = Path(__file__).resolve().parents[1]
    package = repository / 'scripts/route_a_qemu_rtc'
    patch = package / 'qemu-rtc-hooks.patch'
    rtc_source = package / 'source/route_a_qemu_rtc.cpp'
    hooks_manifest = package / 'hooks-manifest.json'
    protected = [common.pin(args.baseline_native, BASELINE_SHA), common.pin(patch, PATCH_SHA),
                 common.pin(rtc_source, RTC_SHA), common.identity(hooks_manifest)]
    protected += [common.identity(p) for p in (args.filelist, args.link_recipe, args.link_environment)]
    recipes, roots = [], set()
    for name, relative_recipe, recipe_hash, relative_source, source_hash, object_hash in RECIPES:
        path = args.compile_root / relative_recipe
        protected.append(common.pin(path, recipe_hash))
        recipe = json.loads(path.read_text().rstrip().rstrip(','))
        source = Path(recipe['file'])
        roots.add(prepared_root(source, relative_source))
        protected.append(common.pin(source, source_hash) if source_hash else common.identity(source))
        command = recipe['arguments']
        common.require(command.count(recipe['file']) == command.count('-o') == 1,
                       'unexpected compile command')
        common.require(not set(command).intersection({'-MD', '-MMD', '-MF', '-MJ', '-save-temps',
                       '-ftime-trace', '-serialize-diagnostics'}), 'recipe has unowned output side effects')
        old_object = Path(recipe['directory']) / command[command.index('-o') + 1]
        protected.append(common.pin(old_object, object_hash))
        recipes.append((name, relative_source, recipe, old_object))
    common.require(len(roots) == 1, 'compile recipes use different prepared source roots')
    original_lines = args.filelist.read_text().splitlines()
    raw_link = json.loads(args.link_recipe.read_text())
    prior = raw_link.get('command', raw_link.get('link_command'))
    common.require(isinstance(prior, dict), 'expected recorded command or link_command')
    common.require(prior['argv'].count('-filelist') == prior['argv'].count('-o') == 1,
                   'unexpected link command')
    baseline_paths = link_inputs(prior['argv'], original_lines)
    output = output_directory(args.output, roots.pop(), repository,
                              [x['path'] for x in protected] + baseline_paths)
    output.mkdir(parents=True)
    report = dict(schema='route-a-qemu-platform-build-v1', status='failed', stage_only=args.stage_only,
                  started=time.time(), kernel_executed=False, protected_inputs=protected)
    try:
        for name, relative, recipe, old_object in recipes[:3]:
            for label in ('baseline', 'overlay'):
                destination = output / label / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(Path(recipe['file']).read_bytes())
        applied = subprocess.run(['patch', '-p1', '--fuzz=0', '--batch', '-i', str(patch)],
                                 cwd=output / 'overlay', capture_output=True)
        (output / 'patch.stdout').write_bytes(applied.stdout)
        (output / 'patch.stderr').write_bytes(applied.stderr)
        common.require(applied.returncode == 0, 'exact RTC hook patch failed')
        manifest = json.loads(hooks_manifest.read_text())
        for item in manifest['files']:
            common.pin(output / 'overlay' / item['path'], item['postimage_sha256'])
        staged_rtc = output / 'rtc/route_a_qemu_rtc.cpp'
        staged_rtc.parent.mkdir()
        staged_rtc.write_bytes(rtc_source.read_bytes())
        commands, replacements = [], {}
        for name, relative, recipe, old_object in recipes:
            labels = ('rtc',) if name == 'IORTC' else ('baseline', 'overlay')
            for label in labels:
                source = staged_rtc if label == 'rtc' else output / label / relative
                target = output / ('rtc.o' if label == 'rtc' else name + '-' + label + '.o')
                argv = recipe['arguments'].copy()
                argv[argv.index(recipe['file'])] = str(source)
                argv[argv.index('-o') + 1] = str(target)
                if label != 'rtc':
                    argv[1:1] = ['-iquote', str(Path(recipe['file']).parent)]
                if label == 'rtc' or (label == 'overlay' and name != 'pe_serial'):
                    argv.insert(1, '-DXNU_ROUTE_A_QEMU_RTC=1')
                if name == 'pe_serial':
                    if label == 'overlay':
                        argv += ['-DPL011_UART=1']
                    argv += ['-MD', '-MF', str(output / (name + '-' + label + '.d'))]
                commands.append(command_record(argv, recipe['directory'], name + '-' + label))
                if label == 'overlay':
                    replacements[str(old_object)] = str(target)
        lines = original_lines.copy()
        for original in replacements:
            common.require(lines.count(original) == 1, 'filelist does not own exactly one replacement object')
        lines = [replacements.get(p, p) for p in lines] + [str(output / 'rtc.o')]
        filelist = output / 'native.filelist'
        filelist.write_text('\n'.join(lines) + '\n')
        argv = prior['argv'].copy()
        argv[argv.index('-filelist') + 1] = str(filelist)
        native = output / 'kernel.fileset-input.macho'
        argv[argv.index('-o') + 1] = str(native)
        for index, argument in enumerate(argv):
            if argument.startswith('-Wl,-map,'):
                argv[index] = '-Wl,-map,' + str(output / 'kernel.map')
        contexts = [x for x in json.loads(args.link_environment.read_text()) if '-filelist' in x['argv']]
        common.require(len(contexts) == 1, 'link environment is ambiguous')
        environment = dict(contexts[0]['environment'], TMPDIR=str(output / 'tmp-link'))
        Path(environment['TMPDIR']).mkdir()
        commands.append(command_record(argv, prior['cwd'], 'link'))
        report.update(commands=commands, replacements=replacements)
        (output / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')
        if args.stage_only:
            report['status'] = 'staged'
        else:
            for command in commands[:-1]:
                execute(command, output)
            for name, _, _, original in recipes[:3]:
                common.require(common.allocated_sections(original) ==
                    common.allocated_sections(output / (name + '-baseline.o')),
                    name + ' baseline recompilation changes allocated bytes')
            before = [common.identity(p) for p in link_inputs(argv, lines)]
            (output / 'link-inputs-before.json').write_text(json.dumps(before, indent=2) + '\n')
            execute(commands[-1], output, environment)
            common.require(before == [common.identity(x['path']) for x in before], 'link input changed')
            symbols = common.verify_symbols(args.baseline_native, native)
            common.require(not symbols['compiler_local_diagnostic_labels_renumbered'],
                           'platform increment unexpectedly changes baseline symbol identities')
            report.update(symbol_contract=symbols,
                          kernel=common.identity(native), link_inputs_unchanged=len(before), status='linked')
        common.require(protected == [common.identity(x['path']) for x in protected], 'protected input changed')
        report['protected_inputs_unchanged'] = True
    except Exception as error:
        report.update(status='failed', error=repr(error))
        raise
    finally:
        report['finished'] = time.time()
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
