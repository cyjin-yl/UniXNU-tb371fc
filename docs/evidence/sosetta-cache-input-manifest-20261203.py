#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Record the input cache as the manifest the independent verifier compares against: file order, sizes, SHA-256, UUIDs, image addresses.

Run with INPUT_DIR OUTPUT_JSON. Only stdlib; the output holds cache metadata (names, sizes, SHA-256, UUIDs, image paths), no cache bytes.
"""
import hashlib, json, struct, sys
from pathlib import Path
src, out = Path(sys.argv[1]), Path(sys.argv[2])
MAIN = 'dyld_shared_cache_arm64e'
main = (src / MAIN).read_bytes()
offset, count = struct.unpack_from('<II', main, 0x188)
names = [MAIN]
for row in range(count):
    at = offset + row * 56
    names.append(MAIN + main[at + 24:at + 56].split(b'\0', 1)[0].decode('ascii'))
symbols = struct.unpack_from('<16s', main, 0x190)[0]
rest = sorted(p.name for p in src.iterdir() if p.name not in names)
files = []
for index, name in enumerate(names + rest):
    data = (src / name).read_bytes()
    files.append(dict(index=index, name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(), uuid=data[0x58:0x68].hex()))
offset, count = struct.unpack_from('<II', main, 0x1C0)
images = []
for row in range(count):
    address, _, _, pathoff = struct.unpack_from('<QQQI', main, offset + row * 32)
    images.append(dict(address=hex(address), path=main[pathoff:main.find(b'\0', pathoff)].decode()))
out.write_text(json.dumps(dict(schema='sosetta-cache-input-manifest-v1', files=files, images=images), indent=1) + '\n')
print(len(files), len(images), [f['name'] for f in files if f['name'] in rest], files[0]['sha256'], hashlib.sha256(out.read_bytes()).hexdigest())
