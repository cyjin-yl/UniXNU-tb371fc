from pathlib import Path
import subprocess
import json
import hashlib
import time

W = Path('/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00')
D = W.parent / 'xnu-static-init-linux-11e'
O = W / 'boot039'
assert not O.exists(), 'duplicate boot039 refused'
observer = W / 'progress-probe008.py'
observer_hash = hashlib.sha256(observer.read_bytes()).hexdigest()
assert observer_hash == '210133052442533cec0b7e805cd6306127df2902c2dbc241125b83aef8a16506'
pins = W / 'boot039-input-pins.json'
pins_hash = hashlib.sha256(pins.read_bytes()).hexdigest()
abi = W.parent / 'xnu-pthread-abi-linux-11e/pthread-abi-review.json'
abi_hash = hashlib.sha256(abi.read_bytes()).hexdigest()
assert abi_hash == 'b19a14cf74532c69b77d8bcde508d77a2ef6c3f642589b046b9fbeb8b49dee54'
assert json.loads(abi.read_text())['static_abi_review_pass'] is True
args = ['/usr/bin/python3', '-B', '-u', str(observer), '--observer-input-pins', str(pins),
    '--kernel', str(W / 'attempt027/kernelcache.plain.macho'),
    '--loaded-image', str(W / 'attempt027/ordinary-loader/kernel.load.bin'),
    '--loader-report', str(W / 'attempt027/ordinary-loader/report.json'),
    '--seed-file', '/work/entry-de594-004-inputs/run003-random-seed.bin',
    '--output', str(O), '--observe-lifecycle', '--observe-vm-finalize', '--timeout', '60',
    '--ramdisk', str(W / 'minimal-root001/root.raw'),
    '--trust-cache', str(D / 'engineering-input01/TrustCache.bin'),
    '--command-line', '-v serial=3 debug=0x14e rd=md0 launchdsuffix=release offline-apfs-load=1',
    '--clang', '/work/route-a-continue-20261123/toolchain/llvm/bin/clang-24',
    '--linker', '/usr/bin/ld.lld', '--objcopy', '/usr/bin/llvm-objcopy',
    '--qemu', '/usr/bin/qemu-system-aarch64']
record = dict(argv=args, started=time.time(), observer_sha256=observer_hash,
              clock_mode='instruction-1ns', cpu_changed=False,
              observer_inputs=dict(path=str(pins), sha256=pins_hash),
              pthread_static_abi_review=dict(path=str(abi), sha256=abi_hash),
              registration_claimed_before_run=False)
receipt = W / 'boot039-command.json'
with receipt.open('x') as handle:
    json.dump(record, handle, indent=2)
with (W / 'boot039.stdout').open('xb') as stdout, (W / 'boot039.stderr').open('xb') as stderr:
    result = subprocess.run(args, cwd=W / 'repo', stdout=stdout, stderr=stderr)
record.update(exit_code=result.returncode, ended=time.time(),
              observer_unchanged=hashlib.sha256(observer.read_bytes()).hexdigest() == observer_hash,
              pins_unchanged=hashlib.sha256(pins.read_bytes()).hexdigest() == pins_hash)
receipt.write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps(record))
raise SystemExit(result.returncode)
