#!/usr/bin/env python3
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback

D = Path(__file__).resolve().parent
O = D / 'build01'
if O.exists():
    raise SystemExit('build01 exists: consume its receipt, never overwrite')
O.mkdir()
receipt = {'schema': 'owner-static-arm64-init-build-v1', 'started': time.time(),
           'owner': '/root/linux_userspace', 'pid': os.getpid(), 'passed': False,
           'guest_executed': False, 'amfi_trust_verified': False,
           'commands': []}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def record():
    (D / 'build01-result.json').write_text(json.dumps(receipt, indent=2) + '\n')


def run(name, argv):
    c = {'name': name, 'argv': list(map(str, argv)), 'started': time.time()}
    p = subprocess.run(c['argv'], cwd=D, capture_output=True)
    (O / (name + '.stdout')).write_bytes(p.stdout)
    (O / (name + '.stderr')).write_bytes(p.stderr)
    c.update({'finished': time.time(), 'returncode': p.returncode,
              'stdout_sha256': hashlib.sha256(p.stdout).hexdigest(),
              'stderr_sha256': hashlib.sha256(p.stderr).hexdigest()})
    receipt['commands'].append(c)
    record()
    if p.returncode:
        raise RuntimeError(name + ': ' + p.stderr.decode(errors='replace')[-2000:])
    return p.stdout


try:
    clang = Path('/work/route-a-continue-20261123/toolchain/llvm/bin/clang-24')
    receipt['source_sha256'] = {p.name: sha(p) for p in D.glob('*') if p.is_file()}
    receipt['tools'] = {'clang_sha256': sha(clang),
                        'llvm_objdump_sha256': sha('/usr/bin/llvm-objdump'),
                        'host_codesign_shim_sha256': sha('/usr/bin/codesign'),
                        'host_codesign_shim_used': False}
    run('clang-version', [clang, '--version'])
    run('assemble', [clang, '--target=arm64-apple-ios27.0', '-mcpu=generic',
                     '-c', D / 'route_a_init.S', '-o', O / 'init.o'])
    run('object', ['/usr/bin/llvm-objdump', '--macho', '--private-headers',
                   '--reloc', '--syms', O / 'init.o'])
    run('build-macho', [sys.executable, D / 'build_static_macho.py',
                        O / 'init.o', O / 'launchd'])
    run('verify', [sys.executable, D / 'verify_static_macho.py', O / 'launchd',
                   '--output', O / 'verification.json'])
    run('macho-headers', ['/usr/bin/llvm-objdump', '--macho', '--private-headers',
                          O / 'launchd'])
    run('macho-disassembly', ['/usr/bin/llvm-objdump', '--macho', '--disassemble',
                              O / 'launchd'])
    report = json.loads((O / 'launchd.json').read_text())
    image = (O / 'launchd').read_bytes()
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    code = image[0x4000:0x4000 + report['code_bytes']]
    instructions = list(decoder.disasm(code, int(report['entry'], 16)))
    assert sum(i.size for i in instructions) == len(code), 'undecoded instruction'
    forbidden = [i.mnemonic for i in instructions
                 if i.mnemonic.startswith(('pac', 'aut', 'bti')) or
                 i.mnemonic in ('retaa', 'retab', 'braa', 'brab', 'blraa', 'blrab')]
    assert not forbidden, forbidden
    traps = [{'address': hex(i.address), 'operand': i.op_str}
             for i in instructions if i.mnemonic == 'svc']
    assert traps and all(t['operand'] == '#0x80' for t in traps)
    receipt['ordinary_isa_audit'] = {'decoded_instructions': len(instructions),
                                    'forbidden_instructions': forbidden,
                                    'darwin_svc_sites': traps}
    receipt['artifact'] = report
    receipt['verification'] = json.loads((O / 'verification.json').read_text())
    receipt['output_sha256'] = {p.name: sha(p) for p in O.iterdir() if p.is_file()}
    receipt['passed'] = True
except BaseException:
    receipt['error'] = traceback.format_exc()
finally:
    receipt['finished'] = time.time()
    record()
print(json.dumps({'passed': receipt['passed'], 'artifact': receipt.get('artifact'),
                  'error': receipt.get('error')}, indent=2))
raise SystemExit(0 if receipt['passed'] else 1)
