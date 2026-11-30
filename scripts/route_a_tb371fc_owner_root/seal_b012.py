#!/usr/bin/env python3
"""Independently check an already finished, read-only b012 diagnostic run."""
from pathlib import Path
import argparse
import hashlib
import json
import math
import os
import stat
import struct


BASE_SEALER_SHA256 = 'e5f9341e7c19c2bd7fb1a539d53fd71d98f16b18a9a097ae68ec474c1d0ac99a'
ROOT_BYTES = 25769803776
ROOT_BLOCKS = 6291456
ROOT_SHA256 = '19a78c9da67c2eb207ee2ce75b2879a1957f5b3a4fb33a8ea63746ee02b0f3eb'
ROOT_UUID = 'F41B6A4A-1970-4137-97DD-20A5EC0D9FA7'
MANIFEST_BYTES = 201327136
MANIFEST_RESERVED_BYTES = 201342976
MANIFEST_SHA256 = 'dd239ac6422b8be7d7031d45dddf702faea82505d3a935e82833d1bd4b95020c'
KEY_SHA256 = '969ab5a99d58140194bd7ff7861c38d4d0eee9cd1024038b7638f9de9e435398'
BUILDER_SHA256 = '021c7af581b7f6496a61e1f3411591b0a2ccbcd0fd4c77d7ebe477c0cf822802'
POLICY_SHA256 = 'f0e5b17f7fe78311845110b2adc7915fae3e7c0d2a0c1268d4b32c4964269db2'
C_VERIFICATION_SHA256 = '8f1664d749a07f1ab6b55f7172df58e0b53155e6b397e41785f18e957e19c9ec'
BASELINE_SHA256 = '012e3ee4e56056445e8abc673ac6e4e92339fcad3c4bb5891fbdf2ed75dcf20c'
PREFLIGHT_SHA256 = 'fc401c3bf8caaae37704a8c324777525bc34ca873a01f2aed6462a2c4e6792a1'
ROLE_SHA256 = {
    'kernel': '94b59a06f36e6f37b0d7a869430372816aaf2c376ddec7f6ec24b02db045255a',
    'native': 'bf59b716caae3f5541affa40ca501a252c44bcd50248ec11a689d536416e73ec',
    'owned_init': '766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b',
}
ROOT_PATH = Path('/work/continuation-20261127-triline-unixnu/'
                 'xnu-full-root-bulk-11e00-20261129/ufs-owned-init-24g-ufs-11e-001/root.raw')
READ_IDENTITIES = {}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_text())


def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def stream_identity(path, expected_size=None):
    """Hash the complete logical file with bounded memory and read-only I/O."""
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode), 'input is not a regular file: ' + str(path))
        if expected_size is not None:
            require(before.st_size == expected_size, 'input size differs: ' + str(path))
        digest, count = hashlib.sha256(), 0
        for data in iter(lambda: source.read(8 * 1024 * 1024), b''):
            digest.update(data)
            count += len(data)
        require(count == before.st_size and
                identity(before) == identity(os.fstat(source.fileno())) == identity(path.stat()),
                'input changed during streaming hash: ' + str(path))
    READ_IDENTITIES[str(path)] = identity(before)
    return dict(size=count, sha256=digest.hexdigest())


def check_preflight(root, path, expected_sha256):
    require(path == root / 'b012-preflight.json', 'unexpected preflight path')
    require(len(expected_sha256) == 64 and
            all(c in '0123456789abcdef' for c in expected_sha256), 'invalid explicit preflight SHA')
    require(expected_sha256 == PREFLIGHT_SHA256 and
            stream_identity(path)['sha256'] == expected_sha256, 'preflight pin differs')
    preflight = read_json(path)
    require(preflight['schema'] == 'route-a-b012-preflight-v1' and preflight['status'] == 'ready',
            'preflight was not frozen ready')
    require(preflight['volume_uuid'] == ROOT_UUID and preflight['runtime'] == {
        'memory_profile': '896m', 'qemu_ram_bytes': 939524096,
        'boot_memory_bytes': 671072256, 'kernel_pa': '0x90004000',
        'timeout_seconds': 300, 'expected_manifest_bytes': MANIFEST_BYTES,
        'expected_manifest_reserved_bytes': MANIFEST_RESERVED_BYTES,
    }, 'preflight runtime contract differs')
    fixed = preflight['fixed_inputs']
    for role, digest in ROLE_SHA256.items():
        require(fixed[role]['sha256'] == digest, 'preflight native/collection/init differs')
    expected = {
        'root_image': (ROOT_PATH, ROOT_SHA256, ROOT_BYTES),
        'builder_report': (ROOT_PATH.parent / 'report.json', BUILDER_SHA256, None),
        'policy_report': (root / 'owner-policy003/report.json', POLICY_SHA256, None),
        'manifest': (root / 'owner-policy003/signed/manifest.bin', MANIFEST_SHA256, MANIFEST_BYTES),
        'c_verification': (root / 'owner-policy003/c-verification.json', C_VERIFICATION_SHA256, 513),
        'trusted_key': (root / 'owner-policy003/signed/trusted-key.bin', KEY_SHA256, 395),
        'baseline_proof': (root / 'b011-ufs-owned-init-proof.json', BASELINE_SHA256, None),
    }
    for label, (filename, digest, size) in expected.items():
        row = preflight[label]
        require(row['path'] == str(filename) and row['sha256'] == digest,
                'preflight source pin differs: ' + label)
        if size is not None:
            require(row['size'] == size, 'preflight size differs: ' + label)
        actual = stream_identity(filename, size)
        require(actual['sha256'] == digest, 'actual source differs: ' + label)
    for label, filename in [('invocation', root / 'b012-invocation.json'),
                            ('observer_pins', root / 'b012-pins.json')]:
        row = preflight[label]
        require(row['path'] == str(filename) and stream_identity(filename)['sha256'] == row['sha256'],
                'preflight invocation/observer input differs: ' + label)
    pins = read_json(root / 'b012-pins.json')
    require(pins['schema'] == 'route-a-progress-probe008-pins-v1' and
            pins['apfs_mountroot_va'] == '0xfffffff00ab3cd08' and
            all(pins[role] == fixed[role] for role in ROLE_SHA256),
            'observer fixed native/collection/init source differs')
    return preflight


def host_interval(entered, returned):
    start, stop = entered['host_time'], returned['host_time']
    require(type(start) in (int, float) and type(stop) in (int, float) and
            math.isfinite(start) and math.isfinite(stop) and 0 <= start <= stop,
            'vr_open host monotonic interval is invalid')
    return dict(entry_host_time=start, return_host_time=stop, elapsed_host_seconds=stop - start,
                clock='observer time.monotonic', includes_observer_overhead=True,
                pure_hash_benchmark=False, guest_cpu_seconds_measured=False)


def registers(event):
    reply = event['raw_core_reply']
    raw = bytes.fromhex(reply)
    require(len(raw) == 268 and len(reply) == event['register_reply_chars'] == 536,
            'unexpected actual core-register packet width')
    require(sha(reply.encode()) == event['register_reply_sha256'], 'register reply hash mismatch')
    values = struct.unpack('<33QI', raw)
    names = [f'x{i}' for i in range(31)] + ['sp', 'pc', 'cpsr']
    decoded = dict(zip(names, values))
    require(decoded == {k: int(v, 16) for k, v in event['registers'].items()},
            'register projection differs from actual packet')
    return decoded


def memory(item):
    require(item['status'] == 'complete', 'memory read incomplete')
    raw = bytes.fromhex(item['data_hex'])
    require(len(raw) == item['bytes_read'] <= item['limit_bytes'] <= 1024,
            'memory read extent mismatch')
    cursor = int(item['address'], 16)
    chunks = []
    for part in item['chunks']:
        data = bytes.fromhex(part['response'])
        require(int(part['address'], 16) == cursor, 'memory chunk not contiguous')
        require(len(data) == part['requested_bytes'], 'short memory chunk')
        require(part['command'] == f'm{cursor:x},{len(data):x}', 'non-read memory operation')
        require(part['response_chars'] == len(part['response']) and
                part['response_sha256'] == sha(part['response'].encode()), 'memory reply hash mismatch')
        chunks.append(data)
        cursor += len(data)
    require(b''.join(chunks) == raw, 'memory chunks disagree with projection')
    return raw


def global_value(event, name, width=4):
    item = event['platform_state']['globals'][name]
    raw = memory(item)
    require(len(raw) == width, 'global ABI width changed: ' + name)
    value = int.from_bytes(raw, 'little')
    require(item['u32_values'] == list(struct.unpack('<' + 'I' * (width // 4), raw)),
            'global u32 projection mismatch')
    if width == 8:
        require(item['u64_value'] == value, 'global u64 projection mismatch')
    return value


def saved_state(item):
    raw = memory(item)
    require(len(raw) == 296 and struct.unpack_from('<II', raw) == (21, 72),
            'unexpected native ARM64 saved-state ABI')
    values = {f'x{i}': value for i, value in enumerate(struct.unpack_from('<29Q', raw, 8))}
    for name, offset in [('fp', 240), ('lr', 248), ('sp', 256), ('pc', 264), ('far', 280)]:
        values[name] = struct.unpack_from('<Q', raw, offset)[0]
    require(values == {k: int(v, 16) for k, v in item['saved'].items()},
            'saved-state register projection mismatch')
    require(struct.unpack_from('<I', raw, 272)[0] & 0x1f == 0, 'syscall did not originate at EL0')
    return values


def adt_tree(raw, at=0, depth=0):
    require(depth < 32 and at + 8 <= len(raw), 'truncated or excessive ADT depth')
    count, children = struct.unpack_from('<II', raw, at)
    require(count <= 1024 and children <= 1024, 'unbounded ADT node')
    at += 8
    properties = {}
    for _ in range(count):
        require(at + 36 <= len(raw), 'truncated ADT property header')
        key, size = struct.unpack_from('<32sI', raw, at)
        key = key.split(b'\0', 1)[0].decode('ascii')
        at += 36
        require(key and key not in properties and at + size <= len(raw),
                'duplicate or truncated ADT property')
        properties[key] = raw[at:at + size]
        at += (size + 3) & -4
        require(at <= len(raw), 'truncated ADT padding')
    nodes = []
    for _ in range(children):
        node, at = adt_tree(raw, at, depth + 1)
        nodes.append(node)
    return dict(properties=properties, children=nodes), at


def child(node, name):
    found = [n for n in node['children'] if n['properties'].get('name') == name + b'\0']
    require(len(found) == 1, 'missing or duplicate ADT child')
    return found[0]


def fileset_native_offset(raw):
    require(struct.unpack_from('<I', raw)[0] == 0xfeedfacf, 'not fileset Mach-O 64')
    count, extent = struct.unpack_from('<II', raw, 16)
    require(32 + extent <= len(raw), 'truncated fileset commands')
    at, found = 32, []
    for _ in range(count):
        command, size = struct.unpack_from('<II', raw, at)
        require(size >= 8 and at + size <= 32 + extent, 'invalid fileset command')
        if command == 0x80000035:
            require(size >= 32, 'truncated fileset member')
            file_offset = struct.unpack_from('<Q', raw, at + 16)[0]
            name_offset = struct.unpack_from('<I', raw, at + 24)[0]
            require(32 <= name_offset < size, 'invalid fileset member name offset')
            name = raw[at + name_offset:at + size].split(b'\0', 1)[0]
            if name == b'com.apple.kernel':
                found.append(file_offset)
        at += size
    require(at == 32 + extent and len(found) == 1, 'fileset native member not unique')
    return found[0]


def native_symbols(raw, header_offset=0):
    require(struct.unpack_from('<I', raw, header_offset)[0] == 0xfeedfacf, 'not native Mach-O 64')
    count, extent = struct.unpack_from('<II', raw, header_offset + 16)
    commands_end = header_offset + 32 + extent
    require(commands_end <= len(raw), 'truncated native load commands')
    at, segments, table = header_offset + 32, [], None
    for _ in range(count):
        command, size = struct.unpack_from('<II', raw, at)
        require(size >= 8 and at + size <= commands_end, 'invalid native command extent')
        if command == 0x19:
            va, span, offset, filebytes = struct.unpack_from('<4Q', raw, at + 24)
            require(offset + filebytes <= len(raw), 'truncated native segment')
            segments.append((va, span, offset, filebytes, struct.unpack_from('<I', raw, at + 60)[0]))
        elif command == 2:
            require(table is None, 'duplicate native symbol table')
            table = struct.unpack_from('<4I', raw, at + 8)
        at += size
    require(at == commands_end and table is not None, 'native command/symbol table mismatch')
    offset, count, strings, size = table
    require(offset + 16 * count <= len(raw) and strings + size <= len(raw), 'truncated symbol table')
    symbols = {}
    for index in range(count):
        name, kind, section, _, value = struct.unpack_from('<IBBHQ', raw, offset + index * 16)
        if kind & 0xe0 or not section:
            continue
        end = raw.find(b'\0', strings + name, strings + size)
        require(name < size and end >= 0, 'invalid symbol string')
        key = raw[strings + name:end].decode('ascii')
        symbols.setdefault(key, []).append(value)
    return symbols, segments


def manifest_transport(root, run, report, progress, events):
    manifest = root / 'owner-policy003/signed/manifest.bin'
    # Its entire 192 MiB table was streamed and pinned by check_preflight.
    manifest_size = manifest.stat().st_size
    payload, = [p for p in report['qemu']['firmware_payloads'] if p['name'] == 'OwnerRootManifest']
    require(payload['path'] == str(manifest) and payload['size'] == manifest_size == MANIFEST_BYTES and
            payload['sha256'] == MANIFEST_SHA256, 'external manifest payload identity differs')
    declared, = [p for p in report['inputs'] if p['path'] == str(manifest)]
    require(declared == {k: payload[k] for k in ('path', 'size', 'sha256')},
            'manifest is absent from immutable input recheck')
    require(report['owner_root_manifest']['authentication_performed'] is False and
            report['owner_root_manifest']['public_key_from_firmware'] is False,
            'planner misrepresents structural validation as authentication')
    boot = (run / 'boot-args.bin').read_bytes()
    adt = (run / 'synthetic-qemu.adt').read_bytes()
    require(struct.unpack_from('<HH', boot) == (2, 2), 'boot argument version changed')
    virtual, physical, memory_size, top = struct.unpack_from('<4Q', boot, 8)
    tree_va, tree_size = struct.unpack_from('<QI', boot, 0x60)
    require(boot[0x1000:0x1000 + tree_size] == adt and tree_size == len(adt),
            'boot argument ADT differs from emitted ADT')
    tree, consumed = adt_tree(adt)
    require(consumed == len(adt), 'unconsumed ADT data')
    chosen = child(tree, b'chosen')
    ranges = child(chosen, b'memory-map')['properties']
    require(set(ranges) == {'name', 'TrustCache', 'OwnerRootManifest'},
            'unexpected firmware payload or public anchor')
    require(len(ranges['OwnerRootManifest']) == 16, 'manifest range ABI changed')
    pa, size = struct.unpack('<QQ', ranges['OwnerRootManifest'])
    rounded = (size + 0x3fff) & -0x4000
    layout = report['layout']
    require((pa, size) == (payload['physical_address'], manifest_size) and
            rounded == MANIFEST_RESERVED_BYTES and pa % 0x4000 == 0 and
            physical == int(layout['physical_base'], 16) == 0x90004000 and
            top == int(layout['top_of_kernel_data'], 16) == pa + rounded and
            physical <= pa < top <= physical + memory_size and size <= memory_size // 2 and
            top <= int(layout['conservative_bootstrap_mapped_end'], 16),
            'manifest reservation is not wholly owned by boot memory')
    args_pa = int(layout['boot_args_pa'], 16)
    require(tree_va == virtual + args_pa + 0x1000 - physical and
            struct.unpack('<Q', chosen['properties']['dram-base'])[0] == 0x80000000 and
            struct.unpack('<Q', chosen['properties']['dram-size'])[0] == 896 * 1024 * 1024,
            'boot/ADT physical memory description differs')
    previous_end = args_pa + len(boot)
    for item in report['qemu']['firmware_payloads']:
        require(item['physical_address'] >= previous_end, 'overlapping boot payloads')
        previous_end = (item['physical_address'] + item['size'] + 0x3fff) & -0x4000
    require(previous_end == top, 'last reservation differs from topOfKernelData')
    for filename in ('boot-args.bin', 'synthetic-qemu.adt'):
        path = run / filename
        rows = [p for p in report['inputs'] if p['path'] == str(path)]
        require(len(rows) == 1 and rows[0]['sha256'] == sha(path.read_bytes()),
                'generated firmware input was changed')
    native = Path(progress['input_identities']['native']['path']).read_bytes()
    before_symbols, _ = native_symbols(native)
    require('_route_a_ufs_owner_manifest' not in before_symbols and
            '_route_a_ufs_owner_manifest_end' not in before_symbols, 'native input embeds a manifest')
    collection = Path(progress['input_identities']['kernel']['path']).read_bytes()
    symbols, segments = native_symbols(collection, fileset_native_offset(collection))
    require('_route_a_ufs_owner_manifest' not in symbols and
            '_route_a_ufs_owner_manifest_end' not in symbols, 'external build has embedded fallback')
    public, = symbols['_route_a_ufs_owner_public_key']
    crypto, = symbols['_vr_xnu_crypto']
    key = (root / 'owner-policy003/signed/trusted-key.bin').read_bytes()
    span, = [s for s in segments if s[0] <= public and public + len(key) <= s[0] + s[3]]
    offset = span[2] + public - span[0]
    require(not span[4] & 2 and collection[offset:offset + len(key)] == key,
            'native anchor is not the pinned separate read-only public key')
    entered, = [e for e in events if e['label'] == '_vr_open']
    returned, = [e for e in events if e['label'] == '_vr_open.return']
    opened, = [e for e in events if e['label'] == '_RouteATb371fcUfsVerifiedOpen.return']
    er = registers(entered)
    snapshot = er['x0']
    require(er['x1'] == size and er['x2'] == public and er['x3'] == 1 and er['x4'] == crypto,
            'actual vr_open arguments differ from copied manifest and native anchor')
    require(snapshot >= 0xffff000000000000 and snapshot + size < 1 << 64 and
            snapshot != virtual + pa - physical and
            all(snapshot + size <= s[0] or snapshot >= s[0] + s[1] for s in segments),
            'parser did not receive a distinct private kernel allocation')
    require(returned['entry_arguments'] == {f'x{i}': hex(er[f'x{i}']) for i in range(8)},
            'vr_open return context differs from the actual entry arguments')
    for event, stage in ((returned, 5), (opened, 6), (events[-1], 6)):
        require(global_value(event, '_route_a_ufs_manifest_source') == 2 and
                global_value(event, '_route_a_ufs_manifest_stage') == stage and
                global_value(event, '_route_a_ufs_manifest_bytes', 8) == size and
                global_value(event, '_route_a_ufs_manifest_copied_bytes', 8) == size and
                global_value(event, '_route_a_ufs_manifest_physical', 8) == pa,
                'actual private-copy/acceptance state differs')
    return dict(source='explicit OwnerRootManifest firmware payload', bytes=size,
                sha256=MANIFEST_SHA256, physical_address=hex(pa), reserved_bytes=rounded,
                private_copy_bytes=size, private_pointer_distinct_from_static_payload=True,
                actual_parser_length_matches=True, final_stage=6,
                public_key_source='independent native read-only anchor',
                public_key_from_firmware=False, embedded_manifest_fallback=False,
                kernel_signature_and_complete_table_authentication_succeeded=True,
                private_snapshot_retained_for_root_lifetime=True,
                vr_open_host_interval=host_interval(entered, returned))


def writer_consumer_large(root, report, serial):
    source = ROOT_PATH.parent / 'report.json'
    writer = read_json(source)
    disk, = report['qemu']['storage_devices']
    require(disk['path'] == str(ROOT_PATH) and writer['passed'] and
            writer['stage'] == 'completed' and writer['payload_roundtrip_exact'] and
            writer['protected_input_identity_unchanged'] and
            writer['source_init_sha256'] == ROLE_SHA256['owned_init'] and
            writer['size_bytes'] == ROOT_BYTES and writer['logical_blocks'] == ROOT_BLOCKS and
            writer['logical_bytes_hashed'] == ROOT_BYTES and
            writer['image']['sha256'] == ROOT_SHA256,
            'qualified large writer root receipt differs')
    require(writer['builder_pins'][str(source.parents[2] /
            'apfs-writer-fix-ufs-11e/writer03/apfs-tool')] ==
            'ca87212597f6f3f69b103ec7786f6b9c8e7831645308cce63730bc750e1de9b3',
            'large root was not created by the qualified writer03')
    row = writer['volume']
    require(row['paddr'] == 25304 and row['block_size'] == 4096,
            'large root APSB location differs')
    with ROOT_PATH.open('rb') as image:
        nx = image.read(4096)
        image.seek(25304 * 4096)
        sb = image.read(4096)
    require(len(nx) == len(sb) == 4096 and nx[0x20:0x24] == b'NXSB' and
            struct.unpack_from('<I', nx, 0x24)[0] == 4096 and
            struct.unpack_from('<Q', nx, 0x28)[0] == ROOT_BLOCKS and
            sb[0x20:0x24] == b'APSB', 'raw 24 GiB APFS geometry differs')
    values = {name: struct.unpack_from('<Q', sb, offset)[0] for name, offset in
              [('xid', 0x10), ('fs_alloc_count', 0x58), ('allocated', 0xe0),
               ('freed', 0xe8), ('doc_xid', 0x420)]}
    require(values == dict(xid=3, fs_alloc_count=14, allocated=9, freed=0, doc_xid=3) and
            all(values[k] == row[k] for k in values) and
            sb[0xf0:0x100] == bytes.fromhex(ROOT_UUID.replace('-', '')) and
            sb[0xf0:0x100].hex() == row['volume_uuid'],
            'raw large-root APSB fields differ from fixed writer03 receipt')
    previous = root / 'b011-ufs-owned-init-proof.json'
    baseline = read_json(previous)
    require(baseline['root_image_sha256'] ==
            '28b0b5ee2b5e841645bedfad9ffe440aa10b1d0b60b641dd1d46a5f3de9e3a74' and
            baseline['apfs_writer_original_consumer']['raw_apsb_fields']['new'] == values,
            'same-payload 64 MiB control has different writer metadata')
    counts = {}
    for name, needle in [('allocation_mismatch', b'fs_alloc_count mismatch'),
                         ('document_index_rebuild', b'doc-id index needs rebuild'),
                         ('document_index_stale', b'doc-id index is stale')]:
        counts[name] = serial.count(needle)
        require(counts[name] == 0 and
                baseline['apfs_writer_original_consumer']['original_consumer_warning_counts'][name]['after'] == 0,
                'original APFS consumer reported a writer warning: ' + name)
    require(b'mount-complete volume RouteATestRoot' in serial,
            'absence of warnings is not paired with an actual completed APFS mount')
    return dict(root_builder_receipt_sha256=BUILDER_SHA256,
                baseline_64m_proof_sha256=BASELINE_SHA256,
                writer_sha256='ca87212597f6f3f69b103ec7786f6b9c8e7831645308cce63730bc750e1de9b3',
                root_bytes=ROOT_BYTES, logical_blocks=ROOT_BLOCKS, apsb_paddr=25304,
                raw_apsb_fields=values, actual_volume_uuid=ROOT_UUID,
                original_consumer_warning_counts=counts, payload_and_init_unchanged=True,
                original_apfs_provider_unchanged=True, large_owned_root_consumer_passed=True,
                full_apple_root_tested=False, complete_apfs_writer_qualification=False)


def memory_profile_evidence(root, run, report):
    argv = report['qemu']['argv']
    require(argv.count('-m') == 1 and argv[argv.index('-m') + 1] == '896',
            'actual QEMU did not use the explicit 896 MiB profile')
    require(argv.count('-M') == 1 and
            argv[argv.index('-M') + 1] ==
            'tb371fc,kernel-load-base=0x80000000,ufs-embedded-ref-clock=on',
            'board machine or explicit firmware load base changed')
    invocation = read_json(root / 'b012-invocation.json')
    require(invocation.count('--tb371fc-memory-profile') == 1 and
            invocation[invocation.index('--tb371fc-memory-profile') + 1] == '896m',
            'memory profile was not explicitly selected')
    layout = report['layout']
    require(int(layout['ram_base'], 16) == 0x80000000 and
            layout['ram_size'] == 896 * 1024 * 1024 and
            int(layout['physical_base'], 16) == 0x90004000 and
            layout['memory_size'] == 0x27ffc000 and
            int(layout['conservative_bootstrap_mapped_end'], 16) == 0xb7e00000,
            'actual profile and final boot layout disagree')
    boot = (run / 'boot-args.bin').read_bytes()
    require(struct.unpack_from('<Q', boot, 0x18)[0] == 0x27ffc000 and
            struct.unpack_from('<Q', boot, 0x478)[0] == 0x27ffc000,
            'both native boot memory-size fields must agree')
    source_pins = {
        'probe_route_a_qemu_entry.py': 'd394ea14ade8abecf46c4198a0a4c77054a84d016dd9d538b004bc5f6c3aaebf',
        'route_a_qemu_platform.py': 'a0f37e5905aa2871923e9ed2e051ff31c1aba191b68a17975a65538bea8cd079',
        'route_a_tb371fc_boot.py': '5a5537d3ebb48695ffeeda0caa84d73698b2473dd52b34bd0dad1dab29e8fb50',
    }
    for name, expected in source_pins.items():
        rows = [r for r in report['inputs'] if Path(r['path']).name == name]
        require(len(rows) == 1 and rows[0]['sha256'] == expected,
                'runtime source pin differs: ' + name)
    require(report['adapter']['unchanged'] and report['adapter']['sha256'] ==
            '233091fad2383bfedc4bc1fcb513d4029f3d5165ca1dbdec38432d08b3a4ce59',
            'fileset profile forwarding adapter differs')
    previous = root / 'b011-ufs-owned-init-proof.json'
    before = read_json(previous)
    require(before['inputs']['kernel']['sha256'] == ROLE_SHA256['kernel'] and
            before['inputs']['native']['sha256'] == ROLE_SHA256['native'] and
            before['inputs']['owned_init']['sha256'] == ROLE_SHA256['owned_init'] and
            before['memory_profile']['selected'] == '896m' and
            before['root_image_sha256'] ==
            '28b0b5ee2b5e841645bedfad9ffe440aa10b1d0b60b641dd1d46a5f3de9e3a74',
            'large-root comparison changed native, collection, init or memory profile')
    return dict(selected='896m', qemu_ram_bytes=896 * 1024 * 1024,
                ram_interval=['0x80000000', '0xb8000000'],
                kernel_physical_start='0x90004000', boot_memory_bytes=0x27ffc000,
                conservative_bootstrap_end='0xb7e00000',
                firmware_hole_start='0xbbb00000', gap_to_hole_bytes=0x3b00000,
                source_pins=source_pins, baseline_64m_root_proof_sha256=BASELINE_SHA256,
                same_native_collection_init_and_memory_profile=True,
                root_geometry_and_uuid_changed=True,
                actual_larger_ram_guest_executed=True,
                large_manifest_runtime_tested=True, manifest_bytes=MANIFEST_BYTES,
                full_apple_userspace_tested=False,
                physical_tablet_memory_map_qualified=False)


def validate_read_accounting(counters):
    measured = ['_route_a_ufs_read_calls', '_route_a_ufs_read_bytes',
                '_route_a_ufs_iokit_reads', '_route_a_ufs_verified_blocks']
    failures = ['_route_a_ufs_integrity_failures', '_route_a_ufs_verified_io_failures',
                '_route_a_ufs_iokit_read_failures']
    for stage in ('authorization', 'final'):
        row = counters[stage]
        require(all(type(row[name]) is int and 0 < row[name] < (1 << 64) for name in measured),
                'read accounting contains zero or invalid counters: ' + stage)
        require(all(row[name] == 0 for name in failures), 'read failure at ' + stage)
        require(row['_route_a_ufs_verified_blocks'] * 4096 == row['_route_a_ufs_read_bytes'],
                'verified block and transport byte accounting disagree: ' + stage)
    require(all(counters['final'][name] >= counters['authorization'][name] for name in measured),
            'read counters decreased after root authorization')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('owned_run_root', type=Path)
    parser.add_argument('--preflight', type=Path)
    parser.add_argument('--preflight-sha256', required=True)
    args = parser.parse_args()
    root = args.owned_run_root.resolve(strict=True)
    run = root / 'b012'
    output = root / 'b012-ufs-owned-init-proof.json'
    require(not output.exists() and not output.is_symlink(), 'proof receipt already exists')
    preflight_path = args.preflight or (root / 'b012-preflight.json')
    preflight = check_preflight(root, preflight_path, args.preflight_sha256)
    progress = read_json(run / 'progress.json')
    report = read_json(run / 'report.json')
    serial = (run / 'serial.log').read_bytes()
    require(progress['status'] == 'actual-checkpoints-and-stopped-registers-captured' and
            'error' not in progress, 'observer did not complete')
    require(progress['guest_bytes_modified'] is False and
            progress['observer_unchanged'] is True and
            progress['owned_init_input_unchanged'] is True and
            progress['pinned_inputs_unchanged'] is True, 'observer immutability receipt missing')
    require(report['input_recheck'] == {'unchanged': True, 'changed_paths': []} and
            report['adapter_inputs_unchanged'] is True, 'runtime inputs changed')
    require(report['machine'] == 'tb371fc' and report['qemu']['clock_mode'] == 'instruction-4ns',
            'different board/clock run')
    require(report['qemu']['reaped'] is True and report['qemu']['exit_code'] == 0,
            'owned QEMU process not reaped normally')
    require(report['status'] == 'failed' and
            report['qemu']['stop_reason'] == 'debugger-snapshot-incomplete',
            'historical generic diagnostic status changed')
    require(report['os_boot_verified'] is False, 'generic full-OS claim changed')
    require([p['name'] for p in report['qemu']['firmware_payloads']] == ['TrustCache', 'OwnerRootManifest'],
            'this proof requires no RAMDisk payload')
    storage, = report['qemu']['storage_devices']
    require(storage['read_only'] is True and storage['lun'] == 0 and storage['bus'] == 'ufs0' and
            storage['format'] == 'raw' and storage['logical_block_size'] == 4096,
            'root is not the pinned read-only UFS LUN')
    pins = ROLE_SHA256
    inputs = {}
    for role, digest in pins.items():
        row = progress['input_identities'][role]
        require(row['path'] == preflight['fixed_inputs'][role]['path'], 'role path differs: ' + role)
        actual = stream_identity(Path(row['path']))
        require(actual['sha256'] == row['sha256'] == digest, 'changed input: ' + role)
        inputs[role] = actual
    require(sha((root / 'board_progress007.py').read_bytes()) == progress['observer_sha256'] ==
            '345fa0a29377bb04e61a965ac13295261501cf9f5b83f57633b045b5769c028c',
            'observer is not the reviewed read-only version')
    require(storage['path'] == preflight['root_image']['path'] == str(ROOT_PATH) and
            storage['sha256'] == ROOT_SHA256, 'owned root image changed')
    qemu = report['tools']['qemu']['resolved_binary']
    require(sha(Path(qemu['path']).read_bytes()) == qemu['sha256'] ==
            'a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb',
            'QEMU input changed')
    policy = read_json(root / 'owner-policy003/c-verification.json')
    require(policy['image_bytes'] == ROOT_BYTES and policy['blocks_verified'] == ROOT_BLOCKS and
            policy['image_sha256'] == ROOT_SHA256 and policy['volume_uuid'] == ROOT_UUID and
            policy['generation'] == 3 and policy['trusted_key_sha256'] == KEY_SHA256 and
            policy['real_c_signature_and_block_verification'] is True and
            policy['original_image_modified'] is False, 'host policy verification contract differs')
    events = progress['events']
    for event in events:
        registers(event)
    require(events[-1]['label'] == 'timed-interrupt' and
            not any(e['label'] == '_DebuggerTrapWithState' for e in events),
            'run ended at an unexpected stop or kernel panic')
    transport = manifest_transport(root, run, report, progress, events)
    writer_pair = writer_consumer_large(root, report, serial)
    memory_profile = memory_profile_evidence(root, run, report)

    def one(label):
        found = [(i, e) for i, e in enumerate(events) if e['label'] == label]
        require(len(found) == 1, 'non-unique checkpoint: ' + label)
        return found[0]

    returns = []
    for name, value in [('_RouteATb371fcUfsOpen', 0), ('_vr_open', 0),
                        ('_RouteATb371fcUfsVerifiedOpen', 0), ('_RouteATb371fcUfsVerifiedRead', 0),
                        ('_RouteATb371fcUfsBlockPublish', 0), ('_RouteATb371fcUfsIokitRoot', 0),
                        ('_IOFindBSDRoot', 0), ('_retained_apfs_mountroot', 0),
                        ('_vfs_mountroot', 0), ('_native_verified_block_root_authorized', 1)]:
        ei, entry = one(name)
        ri, returned = one(name + '.return')
        er, rr = registers(entry), registers(returned)
        require(ei < ri and er['x30'] == rr['pc'] and er['sp'] == rr['sp'],
                'return site/stack differs from the actual entry: ' + name)
        require(all(er[f'x{i}'] == rr[f'x{i}'] for i in range(19, 30)),
                'callee-saved register context changed: ' + name)
        require(returned['return_context_verified'] is True and rr['x0'] & 0xffffffff == value,
                'unexpected actual return: ' + name)
        returns.append(dict(function=name, entry_event=ei, return_event=ri, result=value,
                            raw_core_bytes=268, sp_and_callee_saved_matched=True))

    ci, checkpoint = one('_native_owner_root_checkpoint')
    ai, accepted = one('_native_owner_root_accepted_checkpoint')
    require(one('_vfs_mountroot.return')[0] < ci < ai < one('_load_init_program')[0],
            'root authorization and exec ordering changed')
    expected_globals = {
        '_native_owner_root_apple_autherr': 80, '_native_owner_root_decision': 1,
        '_native_owner_root_readonly': 1, '_native_owner_root_trust_enabled': 1,
        '_native_owner_root_accepted': 1, '_native_owner_root_mount_device': 0x01000002,
        '_native_owner_root_selected_device': 0x01000002, '_rootdev': 0x01000002,
        '_route_a_ufs_owner_query_device': 0x01000002, '_route_a_ufs_owner_query_matches': 1,
        '_route_a_ufs_owner_query_depth': 7, '_route_a_ufs_owner_query_accepted': 1,
        '_route_a_ufs_verified_state': 2, '_route_a_ufs_verified_status': 0,
        '_route_a_ufs_manifest_source': 2, '_route_a_ufs_manifest_stage': 6,
        '_route_a_ufs_error': 0, '_route_a_ufs_iokit_error': 0,
    }
    for event in [accepted, events[-1]]:
        for name, value in expected_globals.items():
            require(global_value(event, name) == value, 'root-state mismatch: ' + name)
        for name in ['_route_a_ufs_integrity_failures', '_route_a_ufs_verified_io_failures',
                     '_route_a_ufs_iokit_read_failures']:
            require(global_value(event, name, 8) == 0, 'real read failure: ' + name)
        uuid = memory(event['platform_state']['owner_query_uuid'])
        require(uuid == ROOT_UUID.encode('ascii') + b'\0', 'actual root UUID differs')
    cr = registers(checkpoint)
    ar = registers(accepted)
    require((cr['x0'], cr['x1'], cr['x2']) == (80, 1, 0x01000002) and
            (ar['x0'], ar['x1']) == (80, 1), 'actual owner checkpoint arguments differ')

    init = Path(progress['input_identities']['owned_init']['path']).read_bytes()
    code = init[0x4000:0x41d8]
    require(len(code) == 472 and sha(code) ==
            '5c2d89343cecef38984aa5edcb7c0451e9fd3408e46069fb2a1a423c7cf5ec62',
            'owned executable code identity changed')
    syscall_returns = []
    offsets = {5: (0x2c,), 20: (0x4c, 0xb8), 4: (0x160,), 93: (0xac, 0x13c)}
    for index, event in enumerate(events):
        if event['label'] != '_owned_syscall_return':
            continue
        rr = registers(event)
        context = event['syscall_context']
        proof = event['owned_init_el0_verification']
        number = context['number']
        require(event['user_return_context_verified'] and proof['verified'] and
                proof['ordinary_return_verified'] and not context['restart'] and
                context['special_return'] is None and context['error'] == 0,
                'owned syscall is not an ordinary successful return')
        require(rr['cpsr'] & 0x2000001f == 0, 'return is not successful actual EL0')
        require(memory(proof['code']) == code, 'actual EL0 code differs from owned input')
        base = int(proof['code_base'], 16)
        relative = rr['pc'] - base
        require(relative in offsets[number] and rr['pc'] == int(context['expected_pc'], 16),
                'unexpected actual owned return instruction')
        require(memory(proof['svc_instruction']) == code[relative - 4:relative] == b'\x01\x10\x00\xd4' and
                memory(proof['user_instruction']) == code[relative:relative + 4],
                'SVC or post-SVC instruction mismatch')
        require(rr['sp'] == context['sp'] and
                all(rr[name] == value for name, value in context['callee_saved'].items()),
                'actual EL0 return context mismatch')
        entry_index = context['inputs']['entry_event_index']
        entry = events[entry_index]
        require(ai < entry_index < index and entry['label'] == '_unix_syscall', 'syscall input not observed')
        state = saved_state(entry['actual_saved_state'])
        require((state['x16'] if state['x16'] else state['x0']) & 0xffff == number and
                state == {k: int(v, 16) for k, v in context['inputs']['entry_saved'].items()},
                'actual syscall entry differs from return context')
        for name, text in context['after_saved'].items():
            if name != 'far':
                actual = rr[{'fp': 'x29', 'lr': 'x30'}.get(name, name)]
                require(actual == int(text, 16), 'EL0 differs from prepared return state: ' + name)
        row = dict(event=index, syscall=number, result=rr['x0'], code_sha256=sha(code),
                   raw_core_bytes=268, actual_el0=True)
        if number == 5:
            require(state['x1'] == 2 and state['x2'] == 0 and rr['x0'] == 0,
                    'unexpected console open arguments/result')
            path = proof['open_path_after_return']
            require(int(path['address'], 16) == state['x0'] and
                    memory(path).split(b'\0', 1)[0] == b'/dev/console', 'console pathname differs')
        elif number == 20:
            require(rr['x0'] == 1, 'actual process is not PID 1')
        elif number == 4:
            buffer = proof['write_buffer_after_return']
            data = memory(buffer)
            require(state['x0'] == 0 and state['x1'] == int(buffer['address'], 16) and
                    state['x2'] == len(data) == rr['x0'], 'console write arguments/result differ')
            row['bytes_after_return'] = data.decode('ascii')
        elif number == 93:
            require(rr['x0'] == 0, 'sleep select did not return normally')
        syscall_returns.append(row)
    require([r['syscall'] for r in syscall_returns] == [5, 20, 4, 4, 93, 20, 4, 4, 93, 20, 4, 4],
            'actual observed syscall sequence changed')
    heartbeats = serial.count(b'ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001')
    require(heartbeats >= 10 and b'ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001' in serial,
            'serial owned-init/heartbeat evidence differs')
    counters = {}
    for label, event in [('authorization', accepted), ('final', events[-1])]:
        counters[label] = {name: global_value(event, name, 8) for name in
            ['_route_a_ufs_read_calls', '_route_a_ufs_read_bytes', '_route_a_ufs_iokit_reads',
             '_route_a_ufs_verified_blocks', '_route_a_ufs_integrity_failures',
             '_route_a_ufs_verified_io_failures', '_route_a_ufs_iokit_read_failures']}
    validate_read_accounting(counters)
    proof = dict(schema='route-a-tb371fc-large-manifest-owned-init-proof-v1',
        status='actual-private-manifest-copy-ufs-owned-root-and-el0-pid1-verified',
        machine='tb371fc', clock_mode='instruction-4ns', synthetic_firmware=True,
        inputs=inputs, root_image_sha256=storage['sha256'], qemu_sha256=qemu['sha256'],
        observer_sha256=progress['observer_sha256'],
        verifier_sha256=sha(Path(__file__).read_bytes()),
        base_b011_verifier_sha256=BASE_SEALER_SHA256,
        preflight_sha256=PREFLIGHT_SHA256, policy_report_sha256=POLICY_SHA256,
        host_c_verification_sha256=C_VERIFICATION_SHA256,
        input_hashing=dict(root_streamed=True, all_logical_root_bytes_hashed=ROOT_BYTES,
                           maximum_hash_read_bytes=8 * 1024 * 1024),
        source_receipts={name: sha((run / name).read_bytes()) for name in
                         ['progress.json', 'report.json', 'serial.log']},
        function_returns=returns, syscall_returns=syscall_returns,
        owner_root=dict(apple_ioctl_errno=80, original_apple_authentication_succeeded=False,
            owner_signature_and_block_policy_accepted=True, readonly=True,
            mount_device='0x01000002', selected_root_device='0x01000002',
            actual_media_uuid=ROOT_UUID,
            unique_media_match=True, exact_selected_media_and_block_ancestors=True,
            ancestor_depth=7, policy_generation=policy['generation'],
            independent_public_key_sha256=policy['trusted_key_sha256']),
        counters=counters, heartbeat_lines=heartbeats, manifest_transport=transport,
        apfs_writer_original_consumer=writer_pair,
        memory_profile=memory_profile,
        sched_tick=global_value(events[-1], '_sched_tick'),
        no_ramdisk=True, original_inputs_unchanged=True, guest_bytes_modified=False,
        qemu_process={name: report['qemu'][name] for name in
                      ['elapsed_seconds', 'stop_reason', 'termination', 'exit_code', 'reaped']},
        generic_report_preserved=dict(status=report['status'], error=report['error'],
            os_boot_verified=report['os_boot_verified'],
            userland_execution_observed=report['userland_execution_observed']),
        full_apple_userspace_verified=False, physical_hardware_verified=False,
        smp_verified=False, firmware_handoff_qualified=False,
        rtc_wall_clock_qualified=False, apfs_writer_general_correctness_qualified=False)
    require(all(identity(Path(path).stat()) == expected for path, expected in READ_IDENTITIES.items()),
            'a pinned input changed during sealing')
    with output.open('x') as destination:
        destination.write(json.dumps(proof, indent=2) + '\n')
    print(json.dumps(dict(path=str(output), sha256=sha(output.read_bytes()),
                         status=proof['status'], heartbeat_lines=heartbeats,
                         actual_syscall_returns=len(syscall_returns)), indent=2))


if __name__ == '__main__':
    main()
