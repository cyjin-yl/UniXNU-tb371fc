#!/usr/bin/env python3
"""Compile/link a real UFS IOKit provider. Linked DATA tokens are not bootable.

No guest is launched. The native needs the separate reviewed fileset importer.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
sys.dont_write_bytecode = True

PACKAGE_PINS = {'source/route_a_tb371fc_ufs_iokit.cpp': '124e78230e4ff1ceaf7c5789428eec28fc167e1e3ac12557d0e5ffa8f1fbc293',
 'include/route_a_tb371fc_ufs_iokit.h': '375c4ae7de835dbf333bcd28e575cc78368a48f4e03a9925853a0e36e4cac279',
 'include/route_a_tb371fc_ufs.h': '5b83f02adc4314fc7a7be90bb8e4a16b9bced9005664f0b8f7a6b59d205f12bf',
 'scripts/compile_provider.py': '8cbb1c61d28432cfdaa1cb11667f3ac42c2d71e777e90173049cef1d4308e088',
 'vendor/source-pin.json': '62d091c30b357ed19fedf2e7599072776e9715f7df23019107d66f50a5ba6d5e',
 'tb371fc-ufs-iokit-hooks.patch': 'b378f414157e3c6960f11525ba5fb263abac2a4ab01a087c3bb5e9b155a98c05'}
FAMILY_IMPORTS = {'__ZN20IOBlockStorageDevice11requestIdleEv',
 '__ZN20IOBlockStorageDevice13doSetPriorityEP26IOBlockStorageDeviceExtentjh',
 '__ZN20IOBlockStorageDevice13setPropertiesEP8OSObject',
 '__ZN20IOBlockStorageDevice20doGetProvisionStatusEyyPjP35IOBlockStorageProvisionDeviceExtenty',
 '__ZN20IOBlockStorageDevice4initEP12OSDictionary',
 '__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass',
 '__ZN20IOBlockStorageDeviceD2Ev',
 '__ZNK20IOBlockStorageDevice11getPropertyEPK8OSSymbol',
 '__ZTV20IOBlockStorageDevice'}
BASE_SHA = '0340f7c30da220dd9558500add106b22ce6c156440026da5843c32452cf2cc78'
BASE_REVIEW_SHA = '853508716ed7d6f7702521650ff6e2525a576d9e9fdca73169ac56770e7ec419'
BASE_LINK_SHA = '5a7778758eac9c9991fb15b0b3eca5623a1932d4d875220c55e17e0ddae80026'
BASE_FILELIST_SHA = 'a318961d4ac118e4bc6aaa00250b7bfdc551f67f65cd315805333d68daed3b4d'
BASE_INPUTS_SHA = 'f9c11743c19766fbb0531a4cdf764bf543760409e46deacdc3aa8c7cdbf1cb2c'
BASE_HOOK_SHA = '1c0c4935247b27a594b055f62e7b7672f03087329a10014352e09320e9a9e26f'
NEW_HOOK_SHA = '3bb2bbd4fd6822135a36bfa4fcc1fbc7f541a56b5dc673068f4c50981d136b00'
RECIPE_SHA = 'e32237d62467f47155bdaf9d168c040c6ba8becfc327c51f8a22e3c3d356cf6e'
PREPARED_HOOK_SHA = '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd'
TARGET_CONDITIONALS_SHA = '2dbd9a6885bd6ece5195c2f67c75e29c63bd7519cbbe8b6bcc6ebd279de118b2'
IMPORTS_ASM_SHA = '6b64b1e5d3ba5bfa684302bafce1035ced15368ac7086f74ab7d03feb44f84d6'
IMPORTS_REVIEW_SHA = '14775fed27ee3b34c5fa72ea90b62fada1632b52e7de52ad87d6ae0d2352aa19'
SUPPORT_PINS = {
 'build_route_a_vm_finalize.py':'4a28e99b7ad945e56e507c639a5537b4bea09719b486ec70d51ff14a41a93662',
 'build_route_a_qemu_platform.py':'05705468215ac7d661c9e24ef207d3556902a57ce12d2a7fc715c9e830f20ec2',
 'build_route_a_tb371fc_console.py':'aafe0329d3957d3d488d6dbfbacad1a4787a418cd6ecb4b61d4b7c858c516ae4',
 'route_a_fileset_native.py':'3201c34991bdab354e26579170637f2cc52b95d0697c266725dc9e20e17b9b87',
}
PRESERVED_OBJECTS = {
 'bsd.o':'e13d855f5388cf9696077ab6c4794a5e93e35aa6eaacb0805fc1471f73a57b32',
 'transport.o':'609e16a9a724c5da24918a6a3e4bac28fd54f788d6a38383c61dfaeafd563173',
 'root_hook.o':'40acfe71cd21cc9266ae1a2aa27f0f49442434a7d2cbb916c1e025788182fef9',
}
HOOK_LINE_DELTA = 2

# Baseline already contains the old +17-line BSD hook. New patch adds two.
STARTUP_LABELS = (
    ("__ZL47__startup_LOCKS_entry_lck_grp_startup_init_", 1218,
     "_lck_grp_startup_init", "__ZL43__startup_lck_grp_spec_gIOPolledCoreFileGrp"),
    ("__ZL47__startup_LOCKS_entry_lck_mtx_startup_init_", 1219,
     "_lck_mtx_startup_init", "__ZL43__startup_lck_mtx_spec_gIOPolledCoreFileMtx"),
    ("__ZL53__startup_EARLY_BOOT_entry_IOResolveCoreFilePath_", 1311,
     "__ZL21IOResolveCoreFilePathv", None),
    ("__ZZ21IOVnodeGetEntitlementE48__startup_ZALLOC_entry___zone_site_register_", 1956,
     "___zone_site_register", "__ZZ21IOVnodeGetEntitlementE4site"),
    ("__ZZL21copyOSStringAsCStringP8OSStringE48__startup_ZALLOC_entry___zone_site_register_", 1629,
     "___zone_site_register", "__ZZL21copyOSStringAsCStringP8OSStringE4site"),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path, expected=None):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    item = dict(path=str(path), size=len(data), sha256=hashlib.sha256(data).hexdigest())
    require(expected is None or item['sha256'] == expected, 'pin mismatch: ' + str(path))
    return item


def unchanged(items):
    require(items == [identity(p['path']) for p in items], 'pinned inputs changed')


def write_json(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_support(directory):
    pins = [identity(directory / name, sha) for name, sha in SUPPORT_PINS.items()]
    sys.path.insert(0, str(directory))
    import build_route_a_vm_finalize as common
    import build_route_a_qemu_platform as platform
    import route_a_fileset_native as native
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if directory in path.parents and path.suffix == '.py':
                item = identity(path)
                if item not in pins:
                    pins.append(item)
    return common, platform, native, pins


def execute(argv, cwd, output, label, report, environment=None):
    row = dict(label=label, argv=argv, cwd=str(cwd), started=time.time())
    report['commands'].append(row)
    with (output / (label + '.stdout')).open('xb') as stdout, (output / (label + '.stderr')).open('xb') as stderr:
        result = subprocess.run(argv, cwd=cwd, env=environment, stdout=stdout, stderr=stderr, timeout=300)
    row.update(returncode=result.returncode, finished=time.time())
    require(result.returncode == 0, label + ' failed; inspect preserved logs')


def check_output(output, protected):
    resolved = output.resolve()
    require(not output.exists() and not output.is_symlink() and not resolved.exists(), 'output must be fresh')
    for root in protected:
        root = Path(root).resolve()
        require(resolved != root and root not in resolved.parents, 'output is inside protected input: ' + str(root))
    return resolved


def verify_symbol_contract(common, native, original, final):
    blobs = [Path(p).read_bytes() for p in (original, final)]
    symbols = [common.defined_symbols(p) for p in (original, final)]
    fixups = [native.offset_fixups(b) for b in blobs]
    renamed = {prefix + str(line): prefix + str(line + HOOK_LINE_DELTA)
               for prefix, line, _, _ in STARTUP_LABELS}
    require(set(symbols[0]) - set(symbols[1]) == set(renamed), 'unexpected original native definition lost')

    def shape(item):
        section = item['section']
        return (item['kind'], None if section is None else
                (section['segment'], section['name'], section['flags']))

    for name, items in symbols[0].items():
        if name in renamed:
            continue
        require(not (Counter(map(shape, items)) - Counter(map(shape, symbols[1].get(name, [])))),
                'original symbol binding or section changed: ' + name)
    records = []
    for prefix, line, callback, argument in STARTUP_LABELS:
        names = (prefix + str(line), prefix + str(line + HOOK_LINE_DELTA))
        descriptors = []
        for i, name in enumerate(names):
            definitions = symbols[i].get(name, [])
            require(len(definitions) == 1, 'ambiguous startup label: ' + name)
            item = definitions[0]
            require(shape(item) == (0x0e, ('__BOOTDATA', '__init_entry_set', 0)),
                    'startup binding/section changed')
            section = item['section']
            relative = item['value'] - section['address']
            require(0 <= relative <= section['size'] - 24, 'startup record outside section')
            offset = section['offset'] + relative
            data = blobs[i][offset:offset + 24]
            for at, target in ((8, callback), (16, argument)):
                pointer = fixups[i].get(item['value'] + at)
                if target is None:
                    require(pointer is None and data[at:at + 8] == bytes(8), 'startup null argument changed')
                else:
                    destinations = symbols[i].get(target, [])
                    require(len(destinations) == 1 and pointer == (destinations[0]['value'], 0, None, None, None),
                            'startup target changed: ' + target)
            descriptors.append(data[:8])
        require(descriptors[0] == descriptors[1], 'startup subsystem/rank changed')
        records.append(dict(before=names[0], after=names[1], subsystem_rank=struct.unpack('<II', descriptors[0]),
                            function=callback, argument=argument))
    return dict(all_external_definitions_retained=True, all_named_code_retained=True,
                all_other_symbol_bindings_and_sections_retained=True,
                hook_line_delta=HOOK_LINE_DELTA, compiler_local_startup_labels_renumbered=records)


def compile_plan(recipe, new_source, target, include, dep, layouts=False):
    argv = list(recipe['arguments'])
    require(argv.count(recipe['file']) == 1 and argv.count('-o') == 1, 'ambiguous compile recipe')
    require(not set(argv).intersection({'-MD', '-MMD', '-MF', '-MJ', '-save-temps', '-ftime-trace',
                                      '-serialize-diagnostics'}), 'compile recipe has unowned output side effects')
    argv[argv.index(recipe['file'])] = str(new_source)
    argv[argv.index('-o') + 1] = str(target)
    argv += ['-DXNU_NATIVE_TB371FC_UFS=1', '-I' + str(include), '-MMD', '-MF', str(dep)]
    if layouts:
        argv += ['-Xclang', '-fdump-vtable-layouts', '-Xclang', '-fdump-record-layouts']
    return argv


def prepare(args):
    baseline = args.baseline_dir.resolve(strict=True)
    package = args.source_package.resolve(strict=True)
    scripts = args.common_scripts.resolve(strict=True)
    recipe_path = args.compile_recipe.resolve(strict=True)
    recipe_pin = identity(recipe_path, RECIPE_SHA)
    recipe = json.loads(recipe_path.read_text().strip().rstrip(','))
    original_source = Path(recipe['file']).resolve(strict=True)
    require(tuple(original_source.parts[-3:]) == ('iokit', 'bsddev', 'IOKitBSDInit.cpp'), 'recipe source differs')
    prepared = original_source.parents[2]
    cwd = Path(recipe['directory']).resolve(strict=True)
    compile_root = cwd.parents[1]
    compatibility = args.target_conditionals.resolve(strict=True)
    review_pin = identity(args.baseline_review, BASE_REVIEW_SHA)
    base_pin = identity(baseline / 'kernel.fileset-input.macho', BASE_SHA)
    review = json.loads(Path(args.baseline_review).read_text())
    require(review.get('status') == 'linked-and-reviewed' and review.get('protected_inputs_unchanged') is True and
            review.get('kernel') == base_pin, 'baseline review does not bind fixed native')
    bound = [identity(__file__), recipe_pin, identity(original_source, PREPARED_HOOK_SHA),
             identity(cwd / 'meta_features.h'), base_pin, review_pin,
             identity(baseline / 'link.json', BASE_LINK_SHA), identity(baseline / 'native.filelist', BASE_FILELIST_SHA),
             identity(baseline / 'link-inputs-before.json', BASE_INPUTS_SHA),
             identity(compatibility, TARGET_CONDITIONALS_SHA)]
    for name, sha in PRESERVED_OBJECTS.items():
        bound.append(identity(baseline / name, sha))
    hook_source = baseline / 'source/iokit/bsddev/IOKitBSDInit.cpp'
    bound.append(identity(hook_source, BASE_HOOK_SHA))
    for name, sha in PACKAGE_PINS.items():
        bound.append(identity(package / name, sha))
    lock = json.loads((package / 'vendor/source-pin.json').read_text())
    require(lock['revision'] == '7edb88fbae296fb7c8ce2f64e115e116e566d51c', 'header revision differs')
    headers = []
    for name, item in lock['files'].items():
        if name.endswith('.h'):
            path = package / 'vendor/IOStorageFamily' / name
            bound.append(identity(path, item['sha256']))
            headers.append(path)
    common, platform, native, helpers = load_support(scripts)
    bound.extend(helpers)
    object_parser = load_module('ufs_iostorage_object_parser', package / 'scripts/compile_provider.py')
    original_lines = (baseline / 'native.filelist').read_text().splitlines()
    for name in PRESERVED_OBJECTS:
        require(original_lines.count(str(baseline / name)) == 1, 'baseline object slot absent/ambiguous: ' + name)
    output = check_output(args.output, [prepared, compile_root, baseline, package / 'source', package / 'include',
                                       package / 'scripts', package / 'vendor', scripts.parent, recipe_path.parent])
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='route-a-tb371fc-iostorage-build-v1', phase='prepare', status='running',
                  started=time.time(), commands=[], protected_inputs=bound, baseline_native=base_pin,
                  baseline_dir=str(baseline), common_scripts=str(scripts), source_package=str(package),
                  compile_recipe=recipe, compile_recipe_pin=recipe_pin,
                  kernel_executed=False, ufs_root_verified=False, native_bootable=False,
                  link_executed=False, transport_and_bsd_recompiled=False)
    try:
        snapshot = output / 'inputs'
        (snapshot / 'source').mkdir(parents=True)
        (snapshot / 'include/IOKit/storage').mkdir(parents=True)
        for name in ('source/route_a_tb371fc_ufs_iokit.cpp', 'include/route_a_tb371fc_ufs_iokit.h',
                     'include/route_a_tb371fc_ufs.h'):
            shutil.copyfile(package / name, snapshot / name)
        for path in headers:
            shutil.copyfile(path, snapshot / 'include/IOKit/storage' / path.name)
        shutil.copyfile(compatibility, snapshot / 'include/TargetConditionals.h')
        overlay = snapshot / 'hook'
        hook = overlay / 'iokit/bsddev/IOKitBSDInit.cpp'
        hook.parent.mkdir(parents=True)
        shutil.copyfile(hook_source, hook)
        patch = snapshot / 'tb371fc-ufs-iokit-hooks.patch'
        shutil.copyfile(package / patch.name, patch)
        execute(['patch', '-p1', '--fuzz=0', '--batch', '-i', str(patch)], overlay, output, 'patch-root-hook', report)
        identity(hook, NEW_HOOK_SHA)
        require(len(hook.read_text().splitlines()) - len(hook_source.read_text().splitlines()) == HOOK_LINE_DELTA,
                'fixed hook line delta differs')
        compiled = {}
        for name, path in [('provider', snapshot / 'source/route_a_tb371fc_ufs_iokit.cpp'), ('root_hook', hook)]:
            target = output / (name + '.o')
            argv = compile_plan(recipe, path, target, snapshot / 'include', output / (name + '.d'), name == 'provider')
            execute(argv, cwd, output, 'compile-' + name, report)
            record = object_parser.macho_object(target)
            require(record['cpu_subtype'] == 0, 'object is not ordinary ARM64')
            require(not record['has_mod_init_func'], 'new early static constructor is forbidden')
            compiled[name] = identity(target)
            write_json(output / (name + '-object.json'), record)
            if name == 'provider':
                require(set(record['family_undefined']) == FAMILY_IMPORTS, 'family import set changed')
            else:
                require('_RouteATb371fcUfsIokitRoot' in record['undefined'], 'new root helper call missing')
                require('_RouteATb371fcUfsBsdRoot' not in record['undefined'], 'old BSD registration still called')
        lines = [compiled['root_hook']['path'] if line == str(baseline / 'root_hook.o') else line for line in original_lines]
        lines += [compiled['provider']['path'], str(output / 'link/imports.o')]
        for name in ('bsd.o', 'transport.o'):
            require(lines.count(str(baseline / name)) == 1, 'preserved object was replaced')
        write_json(output / 'pending-link-plan.json', dict(status='not linked; reviewed imports required',
                   baseline_link=identity(baseline / 'link.json'), filelist=lines,
                   replaced=str(baseline / 'root_hook.o'), replacement=compiled['root_hook'],
                   preserved_objects={n: identity(baseline / n) for n in ('bsd.o', 'transport.o')},
                   imports_object=str(output / 'link/imports.o'), executable=False))
        unchanged(bound)
        report.update(status='compiled-awaiting-reviewed-imports', objects=compiled, protected_inputs_unchanged=True,
                      input_snapshot=[identity(p) for p in sorted(snapshot.rglob('*')) if p.is_file()],
                      family_imports=sorted(FAMILY_IMPORTS), hook_line_delta=HOOK_LINE_DELTA)
    except Exception as error:
        report.update(status='failed', error=repr(error))
        raise
    finally:
        report['finished'] = time.time()
        write_json(output / 'prepare-report.json', report)
        print(json.dumps({k: report.get(k) for k in ('status', 'error', 'objects', 'finished')}))


def link(args):
    stage = args.stage.resolve(strict=True)
    report_path = stage / 'prepare-report.json'
    frozen = json.loads(report_path.read_text())
    require(frozen.get('status') == 'compiled-awaiting-reviewed-imports', 'prepare stage did not pass')
    require(frozen.get('kernel_executed') is False and frozen.get('native_bootable') is False,
            'unexpected preparation claim')
    require(frozen['protected_inputs'][0] == identity(__file__), 'helper changed after prepare')
    unchanged(frozen['protected_inputs'])
    unchanged(frozen['input_snapshot'])
    for item in frozen['objects'].values():
        require(identity(item['path']) == item, 'compiled object changed')
    imported = identity(args.imports_asm, IMPORTS_ASM_SHA)
    review_pin = identity(args.imports_review, IMPORTS_REVIEW_SHA)
    baseline = Path(frozen['baseline_dir'])
    scripts = Path(frozen['common_scripts'])
    package = Path(frozen['source_package'])
    common, platform, native, helpers = load_support(scripts)
    parser = load_module('ufs_iostorage_object_parser', package / 'scripts/compile_provider.py')
    original_inputs = json.loads((baseline / 'link-inputs-before.json').read_text())
    unchanged(original_inputs)
    out = stage / 'link'
    require(not out.exists(), 'link output exists; no retry or overwrite')
    out.mkdir()
    report = dict(schema='route-a-tb371fc-iostorage-link-v1', status='running', started=time.time(), commands=[],
                  preparation=identity(report_path), imports_source=imported, imports_review=review_pin,
                  baseline_native=frozen['baseline_native'], kernel_executed=False, ufs_root_verified=False,
                  native_bootable=False, requires_fileset_import_binding=True)
    try:
        asm = out / 'reviewed-imports.S'
        shutil.copyfile(imported['path'], asm)
        obj = out / 'imports.o'
        recipe = frozen['compile_recipe']
        argv = [recipe['arguments'][0], '--target=arm64-apple-ios27.0.0', '-mcpu=generic',
                '-x', 'assembler', '-c', str(asm), '-o', str(obj)]
        execute(argv, recipe['directory'], out, 'compile-imports', report)
        info = parser.macho_object(obj)
        require(info['cpu_subtype'] == 0, 'import object is not ordinary ARM64')
        require(not info['undefined'], 'import object cannot depend on another undefined symbol')
        require(set(info['defined_external']) == FAMILY_IMPORTS, 'import exports differ from exact provider imports')
        require(not info['has_mod_init_func'], 'import cells may not have a constructor')
        require(all(not (s['size'] and (s['segment'].startswith('__TEXT') or s['name'] in ('__text', '__stubs')))
                    for s in info['sections']), 'import assembly contains executable payload')
        write_json(out / 'imports-object.json', info)
        pending = json.loads((stage / 'pending-link-plan.json').read_text())
        lines = pending['filelist']
        original_lines = (baseline / 'native.filelist').read_text().splitlines()
        expected = [frozen['objects']['root_hook']['path'] if line == str(baseline / 'root_hook.o') else line
                    for line in original_lines]
        expected += [frozen['objects']['provider']['path'], str(obj)]
        require(lines == expected, 'pending filelist changed or dropped a baseline input')
        for name in ('bsd.o', 'transport.o'):
            identity(baseline / name, PRESERVED_OBJECTS[name])
            require(lines.count(str(baseline / name)) == 1, 'original transport/BSD object not preserved')
        filelist = out / 'native.filelist'
        filelist.write_text('\n'.join(lines) + '\n')
        previous = json.loads((baseline / 'link.json').read_text())['command']
        argv = list(previous['argv'])
        require(argv.count('-o') == argv.count('-filelist') == 1, 'ambiguous baseline link argv')
        argv[argv.index('-o') + 1] = str(out / 'kernel.fileset-input.macho')
        argv[argv.index('-filelist') + 1] = str(filelist)
        maps = [i for i, word in enumerate(argv) if word.startswith('-Wl,-map,')]
        require(len(maps) == 1, 'unexpected map output count')
        argv[maps[0]] = '-Wl,-map,' + str(out / 'kernel.map')
        tmp = out / 'tmp'
        tmp.mkdir()
        env = dict(previous['environment'], TMPDIR=str(tmp), TMP=str(tmp), TEMP=str(tmp))
        write_json(out / 'link.json', dict(command=dict(argv=argv, cwd=previous['cwd'], environment=env)))
        inputs = [identity(path) for path in platform.link_inputs(argv, lines)]
        write_json(out / 'link-inputs-before.json', inputs)
        execute(argv, previous['cwd'], out, 'link', report, env)
        unchanged(inputs)
        unchanged(original_inputs)
        unchanged(frozen['protected_inputs'])
        unchanged(frozen['input_snapshot'])
        unchanged(helpers)
        require(identity(args.imports_asm) == imported and identity(args.imports_review) == review_pin,
                'reviewed import input changed')
        kernel = out / 'kernel.fileset-input.macho'
        symbols = common.defined_symbols(kernel)
        require(all(name in symbols for name in FAMILY_IMPORTS), 'native import token absent')
        for name in FAMILY_IMPORTS:
            definitions = symbols[name]
            require(len(definitions) == 1 and definitions[0]['section'] is not None and
                    definitions[0]['section']['segment'] in ('__DATA', '__DATA_CONST'),
                    'native import token is not unique DATA: ' + name)
        require('_RouteATb371fcUfsIokitRoot' in symbols and '_RouteATb371fcUfsBlockPublish' in symbols,
                'real provider/root implementation missing')
        contract = verify_symbol_contract(common, native, frozen['baseline_native']['path'], kernel)
        report.update(status='linked-pending-fileset-import-binding', kernel=identity(kernel),
                      symbol_contract=contract, link_inputs_unchanged=len(inputs),
                      baseline_inputs_unchanged=len(original_inputs), protected_inputs_unchanged=True,
                      imports_object=identity(obj))
    except Exception as error:
        report.update(status='failed', error=repr(error))
        raise
    finally:
        report['finished'] = time.time()
        write_json(out / 'report.json', report)
        print(json.dumps({k: report.get(k) for k in ('status', 'error', 'kernel', 'finished')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    prepare_parser = sub.add_parser('prepare')
    for name in ('baseline-dir', 'baseline-review', 'source-package', 'common-scripts',
                 'compile-recipe', 'target-conditionals', 'output'):
        prepare_parser.add_argument('--' + name, type=Path, required=True)
    link_parser = sub.add_parser('link')
    for name in ('stage', 'imports-asm', 'imports-review'):
        link_parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    (prepare if args.mode == 'prepare' else link)(args)


if __name__ == '__main__':
    main()
