#!/usr/bin/env python3
"""Stage or execute the isolated Route A VM-finalization object replacement.

The prepared tree and baseline objects stay unchanged. This accepts the actual
clang compile-command fragment, the preceding native link command/filelist and
its recorded environment. --stage-only emits the exact commands without running
either compiler or linker. A linked result is still not a boot qualification.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys

SOURCE_SHA = 'c8b7760743aea9a8f72897a2053fb96658fd3a2effc328eaaa0a086714f3702e'
PATCH_SHA = 'b196893e99516cab060be99eb8342daccfc282fc38bf1d17c948fd00e371ecb7'
OVERLAY_SHA = 'a0fb84ffc1cc81bea4c248c699de1d4b9cc6979728a9d183f52308eb4114a6f5'
NATIVE_SHA = '15db725e2992a56354e7ad9912230b1d8236c2563913fe74d4b6d8d114ee70c3'


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    path = Path(path).absolute()
    require(path.is_file() and not path.is_symlink(), 'not a regular input: ' + str(path))
    data = path.read_bytes()
    return dict(path=str(path), size=len(data), sha256=hashlib.sha256(data).hexdigest())


def pin(path, expected):
    record = identity(path)
    require(record['sha256'] == expected, 'input identity differs: ' + str(path))
    return record


def macho_sections(data):
    require(len(data) >= 32 and struct.unpack_from('<I', data)[0] == 0xfeedfacf, 'expected Mach-O64')
    cursor, sections = 32, []
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, cursor)
        require(size >= 8 and cursor + size <= len(data), 'invalid load-command bounds')
        if command == 0x19:
            count, = struct.unpack_from('<I', data, cursor + 64)
            require(72 + count * 80 == size, 'invalid segment section table')
            for i in range(count):
                entry = struct.unpack_from('<16s16sQQIIIIIIII', data, cursor + 72 + 80 * i)
                name, segment = [x.split(b'\0')[0].decode() for x in entry[:2]]
                sections.append(dict(name=name, segment=segment, address=entry[2],
                    size=entry[3], offset=entry[4], flags=entry[8]))
        cursor += size
    return sections


def allocated_sections(path):
    data = Path(path).read_bytes()
    result = {}
    for section in macho_sections(data):
        if section['segment'] == '__DWARF' or section['flags'] & 255 == 1:
            continue
        start, size = section['offset'], section['size']
        require(start + size <= len(data), 'section bytes leave the object')
        key = (section['segment'], section['name'])
        require(key not in result, 'duplicate allocated section')
        result[key] = data[start:start + size]
    return result


def defined_symbols(path):
    data = Path(path).read_bytes()
    require(struct.unpack_from('<4I', data) == (0xfeedfacf, 0x100000c, 0, 2),
            'expected ordinary ARM64 MH_EXECUTE')
    sections = macho_sections(data)
    cursor, table = 32, None
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, cursor)
        if cmd == 2:
            require(table is None and size == 24, 'duplicate or invalid symbol command')
            table = struct.unpack_from('<4I', data, cursor + 8)
        cursor += size
    require(table is not None, 'native symbol table absent')
    off, count, strings, amount = table
    require(off + 16 * count <= len(data) and strings + amount <= len(data), 'symbol table out of bounds')
    result = {}
    for i in range(count):
        name, kind, section, desc, value = struct.unpack_from('<IBBHQ', data, off + 16 * i)
        if kind & 0xe0 or kind & 0xe not in (2, 0xe):
            continue
        require((0 < section <= len(sections) if kind & 0xe == 0xe else section == 0)
                and name < amount, 'invalid defined symbol')
        end = data.find(b'\0', strings + name, strings + amount)
        require(end >= 0, 'unterminated symbol')
        name = data[strings + name:end].decode()
        result.setdefault(name, []).append(dict(kind=kind,
            section=sections[section - 1] if section else None, value=value))
    return result


def verify_symbols(original, final):
    before, after = defined_symbols(original), defined_symbols(final)
    absent = set(before) - set(after)
    families = ('_arm_vm_auxkc_init.__desc.', '_arm_vm_physmap_slide.__desc.')
    for name in absent:
        for item in before[name]:
            require(any(re.fullmatch(re.escape(prefix) + r'\d+', name) for prefix in families)
                    and item['kind'] == 0x0e
                    and (item['section']['segment'], item['section']['name'], item['section']['flags'])
                    == ('__DATA_CONST', '__assert', 0), 'original named implementation was lost: ' + name)
    for name, items in before.items():
        for item in items:
            section = item['section']
            if item['kind'] & 1 or (section and section['flags'] & 0x80000400):
                require(any(other['kind'] == item['kind'] and
                            (other['section'] is None if section is None else
                             other['section'] and other['section']['name'] == section['name']
                             and other['section']['segment'] == section['segment'])
                            for other in after.get(name, [])),
                        'external or named code definition changed kind: ' + name)
    for prefix in families:
        require(sum(len(v) for n, v in before.items() if n.startswith(prefix))
                == sum(len(v) for n, v in after.items() if n.startswith(prefix)),
                'compiler diagnostic descriptor family count changed')
    return dict(all_external_definitions_retained=True, all_named_code_retained=True,
                compiler_local_diagnostic_labels_renumbered=sorted(absent))


def output_directory(candidate, source, input_paths, repository):
    """Resolve every boundary before creating any output or parent directory."""
    source = Path(source).resolve(strict=True)
    require(source.parts[-3:] == ('osfmk', 'arm64', 'arm_vm_init.c'),
            'compile source does not identify the prepared XNU root')
    output = Path(candidate).resolve()
    protected = {source.parents[2], Path(repository).resolve()}
    protected.update(Path(p).resolve(strict=True).parent for p in input_paths)
    require(not any(output.is_relative_to(root) for root in protected),
            'output must be outside the prepared tree, source repository and baseline input directories')
    require(not output.exists(), 'refusing to reuse an output directory')
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compile-recipe', 'baseline-native', 'filelist', 'link-recipe', 'link-environment', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    recipe = json.loads(args.compile_recipe.read_text().rstrip().rstrip(','))
    source = Path(recipe['file'])
    require(source.is_absolute(), 'compile source must be absolute')
    source_pin = pin(source, SOURCE_SHA)
    output = output_directory(args.output, source,
        (args.compile_recipe, args.baseline_native, args.filelist, args.link_recipe, args.link_environment),
        Path(__file__).resolve().parents[1])
    output.mkdir(parents=True)
    report = dict(schema='route-a-native-vm-finalize-v1', status='failed', kernel_executed=False)
    protected = []
    try:
        patch = Path(__file__).resolve().parents[1] / 'patches/xnu-fileset-prelink-finalize.patch'
        protected.append(pin(patch, PATCH_SHA))
        protected.append(pin(args.baseline_native, NATIVE_SHA))
        protected += [identity(p) for p in (args.compile_recipe, args.filelist, args.link_recipe, args.link_environment)]
        protected.append(source_pin)
        command = recipe['arguments']
        require(command.count('-o') == 1 and command.count(str(source)) == 1, 'unexpected compile command')
        old_object = Path(recipe['directory']) / command[command.index('-o') + 1]
        protected.append(identity(old_object))
        commands = []
        for label in ('baseline', 'final'):
            staged = output / label / 'osfmk/arm64/arm_vm_init.c'
            staged.parent.mkdir(parents=True)
            staged.write_bytes(source.read_bytes())
            if label == 'final':
                applied = subprocess.run(['patch', '-p1', '--fuzz=0', '--batch', '-i', str(patch)],
                    cwd=output / label, capture_output=True)
                (output / 'patch.stdout').write_bytes(applied.stdout)
                (output / 'patch.stderr').write_bytes(applied.stderr)
                require(applied.returncode == 0, 'exact source patch failed')
                pin(staged, OVERLAY_SHA)
            argv = command.copy()
            argv[argv.index(str(source))] = str(staged)
            argv[argv.index('-o') + 1] = str(output / (label + '.o'))
            argv[1:1] = ['-iquote', str(source.parent)]
            argv += ['-MD', '-MF', str(output / (label + '.d'))]
            commands.append(dict(label=label, argv=argv, cwd=recipe['directory']))
        lines = args.filelist.read_text().splitlines()
        require(lines.count(str(old_object)) == 1, 'baseline filelist does not own exactly one VM object')
        lines = [str(output / 'final.o') if p == str(old_object) else p for p in lines]
        filelist = output / 'native.filelist'
        filelist.write_text('\n'.join(lines) + '\n')
        prior = json.loads(args.link_recipe.read_text())['command']
        link = prior['argv'].copy()
        require(link.count('-filelist') == link.count('-o') == 1, 'unexpected native link command')
        link[link.index('-filelist') + 1] = str(filelist)
        link[link.index('-o') + 1] = str(output / 'kernel.fileset-input.macho')
        for i, item in enumerate(link):
            if item.startswith('-Wl,-map,'):
                link[i] = '-Wl,-map,' + str(output / 'kernel.map')
        environments = [x for x in json.loads(args.link_environment.read_text()) if '-filelist' in x['argv']]
        require(len(environments) == 1, 'link environment is ambiguous')
        environment = dict(environments[0]['environment'], TMPDIR=str(output / 'tmp-link'))
        Path(environment['TMPDIR']).mkdir()
        commands.append(dict(label='link', argv=link, cwd=prior['cwd'], environment=environment))
        report.update(commands=commands, protected_inputs=protected, patch=identity(patch),
                      prepared_source_unchanged=True, stage_only=args.stage_only)
        (output / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')
        if args.stage_only:
            report['status'] = 'staged'
        else:
            for command in commands[:2]:
                execute(command, output)
            require(allocated_sections(old_object) == allocated_sections(output / 'baseline.o'),
                    'baseline recompilation changes allocated section bytes')
            report['baseline_allocated_sections_equal'] = True
            paths = set(lines)
            for item in link:
                if item.startswith('-Wl,-force_load,'):
                    paths.add(item.split(',', 2)[2])
                elif not item.startswith('-') and item.endswith(('.o', '.a', '.exp', '.plist')):
                    paths.add(item)
            paths.add(str(Path(link[0]).resolve()))
            inputs = [identity(p) for p in sorted(paths)]
            (output / 'link-inputs-before.json').write_text(json.dumps(inputs, indent=2) + '\n')
            execute(commands[2], output)
            require(inputs == [identity(x['path']) for x in inputs], 'link inputs changed')
            final = output / 'kernel.fileset-input.macho'
            report.update(verify_symbols(args.baseline_native, final), status='linked-and-checked',
                          kernel=identity(final), link_inputs_unchanged=len(inputs))
        require(protected == [identity(x['path']) for x in protected], 'protected inputs changed')
    except Exception as exc:
        report.update(status='failed', error=repr(exc))
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'kernel_executed', 'error', 'kernel') if k in report}))
    return int(report['status'] == 'failed')


def execute(command, output):
    label = command['label']
    with (output / (label + '.stdout')).open('xb') as stdout, (output / (label + '.stderr')).open('xb') as stderr:
        result = subprocess.run(command['argv'], cwd=command['cwd'], env=command.get('environment'),
                                stdout=stdout, stderr=stderr, timeout=300)
    command['exit_code'] = result.returncode
    require(result.returncode == 0, label + ' failed; inspect retained logs')


if __name__ == '__main__':
    raise SystemExit(main())
