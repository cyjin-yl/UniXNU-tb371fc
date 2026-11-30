#!/usr/bin/env python3
"""Independently check an already finished, read-only b008 diagnostic run."""
from pathlib import Path
import hashlib
import json
import struct
import sys


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_text())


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


def main():
    require(len(sys.argv) == 2, 'usage: seal_b008.py OWNED_RUN_ROOT')
    root = Path(sys.argv[1]).resolve(strict=True)
    run = root / 'b008'
    output = root / 'b008-ufs-owned-init-proof.json'
    require(not output.exists(), 'proof receipt already exists')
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
    require([p['name'] for p in report['qemu']['firmware_payloads']] == ['TrustCache'],
            'this proof requires no RAMDisk payload')
    storage, = report['qemu']['storage_devices']
    require(storage['read_only'] is True and storage['lun'] == 0 and storage['bus'] == 'ufs0' and
            storage['format'] == 'raw' and storage['logical_block_size'] == 4096,
            'root is not the pinned read-only UFS LUN')
    pins = {
        'kernel': '2d981a8bc7eb765a41a420dbae5f393e9602e2657320c29c4dcabf04f9802735',
        'native': 'b91fab2242524a541dfbadd2e2ee738887403e1b9db4ac8dc007cedf79658347',
        'owned_init': '766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b',
    }
    inputs = {}
    for role, digest in pins.items():
        row = progress['input_identities'][role]
        data = Path(row['path']).read_bytes()
        require(sha(data) == row['sha256'] == digest, 'changed input: ' + role)
        inputs[role] = dict(size=len(data), sha256=digest)
    require(sha((root / 'board_progress006.py').read_bytes()) == progress['observer_sha256'] ==
            '8361d7872158d682913db9f5d5ccdcd3ea5227aa4336191badac342347b63cda',
            'observer is not the reviewed read-only version')
    require(storage['sha256'] == sha(Path(storage['path']).read_bytes()) ==
            '9c4dba817eacf17e088ffe2c574f955517f4294b68f093200d8d359ab1a25388',
            'owned root image changed')
    qemu = report['tools']['qemu']['resolved_binary']
    require(sha(Path(qemu['path']).read_bytes()) == qemu['sha256'] ==
            'a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb',
            'QEMU input changed')
    policy = read_json(root / 'owner-policy001/c-verification.json')
    require(sha((root / 'owner-policy001/c-verification.json').read_bytes()) ==
            'fc850ec6a8acd8743840b717ee82dfbb8c547d092355221c7d83e0eb59f08309',
            'completed host policy verification changed')
    require(sha((root / 'owner-policy001/signed/manifest.bin').read_bytes()) ==
            '8f640e6fef5ebea2d82ec35c208eb28f63e7a8588c7286cfdb4dc9388e173077',
            'signed manifest changed')
    require(sha((root / 'owner-policy001/signed/trusted-key.bin').read_bytes()) ==
            '969ab5a99d58140194bd7ff7861c38d4d0eee9cd1024038b7638f9de9e435398',
            'independent public anchor changed')
    events = progress['events']
    for event in events:
        registers(event)
    require(events[-1]['label'] == 'timed-interrupt' and
            not any(e['label'] == '_DebuggerTrapWithState' for e in events),
            'run ended at an unexpected stop or kernel panic')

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
        '_route_a_ufs_error': 0, '_route_a_ufs_iokit_error': 0,
    }
    for event in [accepted, events[-1]]:
        for name, value in expected_globals.items():
            require(global_value(event, name) == value, 'root-state mismatch: ' + name)
        for name in ['_route_a_ufs_integrity_failures', '_route_a_ufs_verified_io_failures',
                     '_route_a_ufs_iokit_read_failures']:
            require(global_value(event, name, 8) == 0, 'real read failure: ' + name)
        uuid = memory(event['platform_state']['owner_query_uuid'])
        require(uuid == b'AF2058A3-8163-424F-B52E-A31142AC313C\0', 'actual root UUID differs')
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
    require(heartbeats == 30 and b'ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001' in serial,
            'serial owned-init/heartbeat evidence differs')
    counters = {}
    for label, event in [('authorization', accepted), ('final', events[-1])]:
        counters[label] = {name: global_value(event, name, 8) for name in
            ['_route_a_ufs_read_calls', '_route_a_ufs_read_bytes', '_route_a_ufs_iokit_reads',
             '_route_a_ufs_verified_blocks', '_route_a_ufs_integrity_failures',
             '_route_a_ufs_verified_io_failures', '_route_a_ufs_iokit_read_failures']}
    require(counters['authorization']['_route_a_ufs_read_calls'] == 53 and
            counters['authorization']['_route_a_ufs_verified_blocks'] == 53 and
            counters['authorization']['_route_a_ufs_read_bytes'] == 217088 and
            counters['final']['_route_a_ufs_read_calls'] == 56 and
            counters['final']['_route_a_ufs_verified_blocks'] == 62 and
            counters['final']['_route_a_ufs_read_bytes'] == 253952, 'read accounting differs')
    proof = dict(schema='route-a-tb371fc-ufs-owned-init-proof-v1',
        status='actual-ufs-authenticated-owned-root-and-el0-pid1-verified',
        machine='tb371fc', clock_mode='instruction-4ns', synthetic_firmware=True,
        inputs=inputs, root_image_sha256=storage['sha256'], qemu_sha256=qemu['sha256'],
        observer_sha256=progress['observer_sha256'],
        verifier_sha256=sha(Path(__file__).read_bytes()),
        source_receipts={name: sha((run / name).read_bytes()) for name in
                         ['progress.json', 'report.json', 'serial.log']},
        function_returns=returns, syscall_returns=syscall_returns,
        owner_root=dict(apple_ioctl_errno=80, original_apple_authentication_succeeded=False,
            owner_signature_and_block_policy_accepted=True, readonly=True,
            mount_device='0x01000002', selected_root_device='0x01000002',
            actual_media_uuid='AF2058A3-8163-424F-B52E-A31142AC313C',
            unique_media_match=True, exact_selected_media_and_block_ancestors=True,
            ancestor_depth=7, policy_generation=policy['generation'],
            independent_public_key_sha256=policy['trusted_key_sha256']),
        counters=counters, heartbeat_lines=heartbeats,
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
    output.write_text(json.dumps(proof, indent=2) + '\n')
    print(json.dumps(dict(path=str(output), sha256=sha(output.read_bytes()),
                         status=proof['status'], heartbeat_lines=heartbeats,
                         actual_syscall_returns=len(syscall_returns)), indent=2))


if __name__ == '__main__':
    main()
