"""Replace only the qualified copyio object, then remap the retained providers."""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import time
import traceback

W = Path('/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00')
B = W / 'native-platform001'
O = W / 'native-uaccess001'
sys.path.insert(0, str(W / 'repo/scripts'))
import build_route_a_vm_finalize as M
from build_route_a_qemu_platform import link_inputs

parser = argparse.ArgumentParser()
parser.add_argument('--compile-report', type=Path, required=True)
parser.add_argument('--compile-report-sha256', required=True)
args = parser.parse_args()


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return dict(path=str(path), size=len(data), sha256=hashlib.sha256(data).hexdigest())


def pin(path, expected):
    value = identity(path)
    assert value['sha256'] == expected, value
    return value


protected = [pin(args.compile_report, args.compile_report_sha256),
    pin(B / 'kernel.fileset-input.macho', '8f13f53c5840d92bbdca7099a35ee434ccdb15e5694af553649e6c0677f8b81d')]
compiled = json.loads(args.compile_report.read_text())
assert compiled['status'] == 'compiled-and-baseline-checked' and compiled['returncode'] == 0
assert compiled['baseline_allocated_sections_equal'] and compiled['inputs_unchanged']
assert compiled['baseline_evidence_unchanged'] and compiled['source_unchanged']
assert compiled['additional_target_feature_arguments'] == ['-Xclang', '-target-feature', '-Xclang', '+pan']
assert compiled['argv'].count('XNU_NATIVE_PAN=1') == compiled['argv'].count('-mcpu=generic') == 1
assert not any('XNU_NATIVE_PAN=0' in item for item in compiled['argv'])
for item in compiled['inputs']:
    protected.append(pin(item['path'], item['sha256']))
original = compiled['original_object']
replacement = compiled['replacement_object']
assert original['sha256'] == 'c8dcc0ecab436cdb322d2d8ee6ac55bbe6692c8d9e8ca65e9214d6c871ff7315'
protected += [pin(original['path'], original['sha256']), pin(replacement['path'], replacement['sha256'])]
assert struct.unpack_from('<4I', Path(replacement['path']).read_bytes()) == (0xfeedfacf, 0x100000c, 0, 1)
filelist = B / 'native.filelist'
lines = filelist.read_text().splitlines()
assert lines.count(original['path']) == 1 and replacement['path'] not in lines
previous_path = B / 'link.json'
environment_path = W.parent / 'fileset-bulk-20261129/native-stack002/commands.json'
map_template = W / 'run024.py'
protected += [identity(path) for path in (filelist, previous_path, environment_path, map_template)]
assert O.parent.resolve() == W.resolve() and not O.exists()
O.mkdir()
report = dict(schema='route-a-native-uaccess-v1', status='running', started=time.time(),
    kernel_executed=False, protected_inputs=protected, original_object=original,
    replacement_object=replacement, compiler_cpu_unchanged=True,
    sole_target_feature_added='PAN', whole_kernel_recompiled=False,
    compiler_report=identity(args.compile_report))
try:
    final_lines = [replacement['path'] if line == original['path'] else line for line in lines]
    output_filelist = O / 'native.filelist'
    output_filelist.write_text('\n'.join(final_lines) + '\n')
    previous = json.loads(previous_path.read_text())['command']
    argv = previous['argv'].copy()
    argv[argv.index('-filelist') + 1] = str(output_filelist)
    output = O / 'kernel.fileset-input.macho'
    argv[argv.index('-o') + 1] = str(output)
    for index, item in enumerate(argv):
        if item.startswith('-Wl,-map,'):
            argv[index] = '-Wl,-map,' + str(O / 'kernel.map')
    contexts = [x for x in json.loads(environment_path.read_text()) if '-filelist' in x['argv']]
    assert len(contexts) == 1
    environment = dict(contexts[0]['environment'], TMPDIR=str(O / 'tmp-link'))
    Path(environment['TMPDIR']).mkdir()
    command = dict(argv=argv, cwd=previous['cwd'], environment=environment)
    (O / 'link.json').write_text(json.dumps(dict(command=command), indent=2) + '\n')
    before = [identity(path) for path in link_inputs(argv, final_lines)]
    (O / 'link-inputs-before.json').write_text(json.dumps(before, indent=2) + '\n')
    with (O / 'link.stdout').open('wb') as stdout, (O / 'link.stderr').open('wb') as stderr:
        result = subprocess.run(argv, cwd=previous['cwd'], env=environment,
                                stdout=stdout, stderr=stderr, timeout=300)
    report['link_exit_code'] = result.returncode
    result.check_returncode()
    report['kernel'] = identity(output)
    assert before == [identity(x['path']) for x in before]
    assert protected == [identity(x['path']) for x in protected]
    report.update(link_inputs_unchanged=len(before), protected_inputs_unchanged=True)
    report['symbol_contract'] = M.verify_symbols(B / 'kernel.fileset-input.macho', output)
    symbols = M.defined_symbols(output)
    required = ('_copyin', '_copyout', '_copyinstr', '_pthread_kext_register',
                '_RouteAQemuRTCInitialize', '_pl011_uart_transmit_data', '_ml_unsafe_kernel_text', '_vfs_fsadd')
    assert all(name in symbols for name in required)
    report.update(status='linked', required_symbols={name: [hex(x['value']) for x in symbols[name]]
                                                   for name in required})
except BaseException as error:
    report.update(status='failed', error=repr(error))
    traceback.print_exc()
finally:
    report['finished'] = time.time()
    (O / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'protected_inputs'}, indent=2), flush=True)
if report['status'] != 'linked':
    raise SystemExit(1)

mapping = map_template.read_text()
assert mapping.count('attempt024') == mapping.count('native-vm001') == 1
mapping = mapping.replace('attempt024', 'attempt027').replace('native-vm001', 'native-uaccess001')
mapping = mapping.replace('717cf996e498a90c7bcbc948648898cfb79aea0ec3730fdd04acf1f415924c5a',
                          report['kernel']['sha256'])
old_root = '"com.apple.filesystems.apfs"]'
assert mapping.count(old_root) == 1
mapping = mapping.replace(old_root, '"com.apple.filesystems.apfs","com.apple.kec.pthread"]')
map_script = W / 'run027.py'
with map_script.open('x') as handle:
    handle.write(mapping)
raise SystemExit(subprocess.run([sys.executable, '-B', '-u', str(map_script)]).returncode)
