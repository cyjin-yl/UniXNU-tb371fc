#!/usr/bin/env python3
"""Independently seal raw debugger packets from the owned PACGA EL0 probe.

This proves register/exception-return behavior and same-boot-key consistency.
It neither reads a private key nor supplies an independent signature oracle.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from route_a_pacga_el0.x18_return import bind_gate, verify as verify_x18_return
from route_a_pacga_el0.fiq_chain import verify_window


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


def full_code(item, base, expected):
    require(item['status'] == 'complete' and int(item['address'], 16) == base,
            'complete-code read has a different base')
    require(item['requested_bytes'] == len(expected) == 3160, 'complete-code extent changed')
    cursor = base
    raw = bytearray()
    for chunk in item['chunks']:
        require(int(chunk['address'], 16) == cursor, 'complete-code chunks are not contiguous')
        value = memory(chunk)
        raw.extend(value)
        cursor += len(value)
    require(bytes(raw) == bytes.fromhex(item['data_hex']) == expected,
            'actual complete code differs from the signed owned program')


def check_pacga(progress, build, code, gate):
    require(build['case_count'] == len(build['sites']) == 54, 'incomplete case specification')
    require(len(code) == build['code_bytes'] == 3160 and sha(code) == build['code_sha256'],
            'compiled probe code pin mismatch')
    events = progress['events']
    times = [event['host_time'] for event in events]
    require(all(type(value) in (int, float) and math.isfinite(value) for value in times) and
            all(left <= right for left, right in zip(times, times[1:])),
            'raw event time order is not finite and chronological')
    decoded = [registers(event) for event in events]
    selected = [(i, event) for i, event in enumerate(events)
                if event['label'] in ('_owned_pacga_pre', '_owned_pacga_post')]
    require(len(selected) == 108, 'not all 54 real PACGA transitions were captured')
    first_pre = decoded[selected[0][0]]
    base = first_pre['pc'] - build['sites'][0]['offset']
    require(0 < base < base + len(code) < 1 << 63 and base % 4096 == 0,
            'invalid actual EL0 code base')
    results, signature_by_operands, group_operands = [], {}, {}
    for index, site in enumerate(build['sites']):
        (pre_index, pre_event), (post_index, post_event) = selected[index * 2:index * 2 + 2]
        require(pre_event['label'] == '_owned_pacga_pre' and post_event['label'] == '_owned_pacga_post',
                'PACGA pre/post event order changed')
        require(site['index'] == index and pre_index < post_index, 'case ordering changed')
        before, post = decoded[pre_index], decoded[post_index]
        after = post
        require(before['cpsr'] & 31 == after['cpsr'] & 31 == 0, 'PACGA observation is not at actual EL0')
        require(before['pc'] == base + site['offset'] and after['pc'] == base + site['post_offset'],
                'PACGA observation is at another instruction')
        require(before['sp'] == after['sp'] and before['sp'] % 16 == 0, 'PACGA changed SP')
        require(before['cpsr'] & 0xf0000000 == site['nzcv'] == (index % 16) << 28,
                'the intended NZCV input was not observed')
        require((before['cpsr'] ^ after['cpsr']) & 0xf0000000 == 0, 'PACGA changed NZCV')
        require(pre_event['host_time'] <= post_event['host_time'], 'observation time order changed')
        observed_code = memory(pre_event['pacga_instruction'])
        require(int(pre_event['pacga_instruction']['address'], 16) == before['pc'] and
                observed_code == code[site['offset']:site['offset'] + 8], 'SVC/branch bytes differ')
        word, branch = struct.unpack('<II', observed_code)
        immediate = word >> 5 & 0xffff
        rd, rn, rm = immediate & 31, immediate >> 5 & 31, immediate >> 10 & 31
        require(word & 0xfff0001f == 0xd4100001 and word == int(site['svc_word'], 16),
                'instruction is not the bound PACGA SVC')
        require((rd, rn, rm) == (site['rd'], site['rn'], site['rm']), 'SVC operands disagree with specification')
        require(branch >> 26 == 0b000101, 'post-SVC instruction is not a direct B')
        displacement = branch & 0x3ffffff
        if displacement & (1 << 25):
            displacement -= 1 << 26
        require(before['pc'] + 4 + 4 * displacement == after['pc'], 'direct post-SVC branch target differs')
        case_cell = memory(pre_event['pacga_case_id'])
        require(int(pre_event['pacga_case_id']['address'], 16) == before['sp'] + 0x400 and
                len(case_cell) == 8 and int.from_bytes(case_cell, 'little') == index,
                'actual case cell differs')
        after, policy = verify_window(post_event.get('x18_return_gate'),
            gate=gate, expected_pc=before['pc'] + 4, post_pc=post['pc'],
            expected_sp=before['sp'], expected_esr=0x56000000 | immediate,
            before_time=pre_event['host_time'], post_event=post_event,
            anchor=dict(pre_event=pre_index, case_index=index, el0_event=post_index),
            registers=registers, memory=memory)
        require(after['sp'] == before['sp'] and after['cpsr'] == before['cpsr'],
                'actual PACGA endpoint SP or CPSR differs')
        unchanged = [reg for reg in range(31) if reg != rd]
        require(all(before[f'x{reg}'] == after[f'x{reg}'] for reg in unchanged),
                'PACGA changed a non-destination GPR in case ' + str(index))
        value = 0 if rn == 31 else before[f'x{rn}']
        modifier = before['sp'] if rm == 31 else before[f'x{rm}']
        operands = value, modifier
        require(group_operands.setdefault(site['group'], operands) == operands,
                'equality group has different actual inputs')
        if site['group'] == 'value-modifier':
            require(operands == (0x0123456789abcdef, 0x0fedcba987654321), 'prepared operands differ')
        signature = None if rd == 31 else after[f'x{rd}']
        if signature is not None:
            require(signature & 0xffffffff == 0, 'signature low bits are not zero')
            require(signature_by_operands.setdefault(operands, signature) == signature,
                    'same-key signature recomputation differs')
        results.append(dict(index=index, name=site['name'], rd=rd, rn=rn, rm=rm,
                            x18_return_policy=policy,
                            pre_event=pre_index, post_event=post_index,
                            value=hex(value), modifier=hex(modifier),
                            signature=None if signature is None else hex(signature),
                            unchanged_gpr_count=len(unchanged), sp_unchanged=True, nzcv_unchanged=True))
    last_event = selected[-1][1]
    full_code(last_event['pacga_final_code'], base, code)

    def unique(label=None, offset=None):
        matches = [(i, event) for i, event in enumerate(events)
                   if (label is None or event['label'] == label) and
                   (offset is None or decoded[i]['pc'] == base + offset)]
        require(len(matches) == 1, 'missing or repeated ordinary control observation')
        return matches[0]

    symbols = build['symbols']
    normal_pre, normal_event = unique('_owned_pacga_normal_pre')
    normal_post, normal_return = unique('_owned_syscall_return', symbols['_route_a_pacga_normal_after'])
    delay_pre, delay_event = unique('_owned_pacga_delay_pre')
    delay_post, delay_return = unique('_owned_syscall_return', symbols['_route_a_pacga_delay_after'])
    require(results[-2]['post_event'] < normal_pre < normal_post < delay_pre < delay_post < results[-1]['pre_event'],
            'ordinary syscall/scheduler control is not between the last two PACGA cases')
    for i in (normal_pre, normal_post, delay_pre, delay_post):
        require(decoded[i]['cpsr'] & 31 == 0, 'ordinary control is not at EL0')
    require(decoded[normal_pre]['pc'] == base + symbols['_route_a_pacga_normal_svc'] and
            decoded[normal_pre]['x16'] == 20 and decoded[normal_pre]['x18'] == 0x1818,
            'ordinary getpid precondition differs')
    require(decoded[normal_post]['x0'] == 1 and decoded[normal_post]['x18'] == 0 and
            not decoded[normal_post]['cpsr'] & 0x20000000, 'normal getpid or x18 policy differs')
    require(decoded[normal_pre]['sp'] == decoded[normal_post]['sp'], 'normal getpid SP changed')
    for event, number in ((normal_return, 20), (delay_return, 93)):
        context = event['syscall_context']
        require(context['number'] == number and context['error'] == 0 and
                event['user_return_context_verified'], 'ordinary return context not matched')
    require(decoded[delay_pre]['pc'] == base + symbols['_route_a_pacga_delay_svc'] and
            decoded[delay_pre]['x16'] == 93 and all(decoded[delay_pre][f'x{i}'] == 0 for i in range(4)),
            'select arguments differ')
    require(decoded[delay_pre]['x4'] == decoded[delay_pre]['sp'] + 0x600,
            'select timeout pointer differs')
    timeval = memory(delay_event['original_delay_timeval'])
    require(int(delay_event['original_delay_timeval']['address'], 16) == decoded[delay_pre]['x4'] and
            struct.unpack('<qii', timeval) == (5, 0, 0), 'original select timeout was not five seconds')
    require(decoded[delay_post]['x0'] == 0 and not decoded[delay_post]['cpsr'] & 0x20000000,
            'select did not return successfully')
    require(decoded[delay_pre]['sp'] == decoded[delay_post]['sp'], 'select SP changed')
    for event, index in ((normal_event, normal_pre), (delay_event, delay_pre)):
        require(int(event['ordinary_instruction']['address'], 16) == decoded[index]['pc'] and
                memory(event['ordinary_instruction']) == bytes.fromhex('011000d4'), 'ordinary SVC bytes differ')
    return dict(code_base=hex(base), code_bytes=len(code), code_sha256=sha(code),
                completed_cases=len(results), nzcv_input_masks=sorted({site['nzcv'] for site in build['sites']}),
                cases=results,
                pacga_endpoint_counts={kind: sum(row['x18_return_policy']['endpoint']['source'] == kind
                                                for row in results)
                                       for kind in ('post-el0-core', 'fiq-saved-el0-state')},
                observed_fiq_return_count=sum(row['x18_return_policy']['fiq_return_count']
                                             for row in results),
                normal_getpid_and_one_shot_x18_policy=True,
                select_input_seconds=5, select_return=0,
                same_inputs_after_scheduler_wait=True, private_key_read=False,
                independent_signature_value_oracle=False)


def file_pin(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return dict(bytes=path.stat().st_size, sha256=digest.hexdigest())


def saved_state(item):
    raw = memory(item)
    require(len(raw) == 296 and struct.unpack_from('<II', raw) == (21, 72),
            'unexpected native ARM64 saved-state ABI')
    values = {f'x{i}': value for i, value in enumerate(struct.unpack_from('<29Q', raw, 8))}
    for name, offset in (('fp', 240), ('lr', 248), ('sp', 256), ('pc', 264), ('far', 280)):
        values[name] = struct.unpack_from('<Q', raw, offset)[0]
    require(values == {name: int(value, 16) for name, value in item['saved'].items()},
            'saved-state projection differs from actual memory')
    cpsr = struct.unpack_from('<I', raw, 272)[0]
    esr = struct.unpack_from('<Q', raw, 288)[0]
    require(cpsr == int(item['cpsr'], 16) and esr == int(item['esr'], 16),
            'saved exception-state projection differs')
    require(cpsr & 31 == 0 and esr == 0x56000080, 'not an actual ordinary EL0 SVC state')
    return values, cpsr


def syscall_chain(events, index, gate):
    """Bind a real EL0 return to raw entry, helper entry and helper return."""
    event, actual = events[index], registers(events[index])
    require(event['label'] == '_owned_syscall_return', 'not an owned syscall return')
    context = event['syscall_context']
    require(context['error'] == 0 and context['restart'] is False and context['special_return'] is None,
            'not an ordinary successful syscall')
    entry_index = context['inputs']['entry_event_index']
    require(0 <= entry_index < index and events[entry_index]['label'] == '_unix_syscall',
            'missing earlier raw syscall entry')
    entry = events[entry_index]
    entered, _ = saved_state(entry['actual_saved_state'])
    state_address = int(entry['actual_saved_state']['address'], 16)
    require(registers(entry)['x0'] == state_address and entered['x16'] == context['number'] and
            entered == {k: int(v, 16) for k, v in context['inputs']['entry_saved'].items()},
            'syscall entry does not match the observed return')
    helpers = [(i, value) for i, value in enumerate(events[entry_index + 1:index], entry_index + 1)
               if value['label'] == '_arm_prepare_syscall_return' and
               registers(value)['x1'] == state_address]
    require(len(helpers) == 1, 'raw return-helper entry is not unique')
    helper_index, helper = helpers[0]
    helper_regs = registers(helper)
    before, _ = saved_state(helper['before_return_state'])
    require(int(helper['before_return_state']['address'], 16) == state_address and
            helper_regs['x3'] & 0xffffffff == 0 and
            all(before[k] == entered[k] for k in ['pc', 'sp', 'x16', 'fp'] +
                [f'x{i}' for i in range(19, 29)]), 'raw helper input context differs')
    returned = [(i, value) for i, value in enumerate(events[helper_index + 1:index], helper_index + 1)
                if value['label'] == '_arm_prepare_syscall_return.return' and
                int(value['after_return_state']['address'], 16) == state_address]
    require(len(returned) == 1, 'raw return-helper completion is not unique')
    return_index, returned_event = returned[0]
    returned_regs = registers(returned_event)
    require(returned_regs['pc'] == helper_regs['x30'] and
            returned_regs['sp'] == helper_regs['sp'] and
            all(returned_regs[f'x{i}'] == helper_regs[f'x{i}'] for i in range(19, 30)),
            'return-helper raw SP/callee-saved/LR context differs')
    prepared, prepared_cpsr = saved_state(returned_event['after_return_state'])
    require(prepared == {k: int(v, 16) for k, v in context['after_saved'].items()},
            'prepared state projection differs from raw memory')
    policy = verify_x18_return(event.get('x18_return_gate'),
        kind='ordinary', gate=gate, expected_pc=entered['pc'],
        expected_sp=entered['sp'], expected_esr=0x56000080,
        before_time=returned_event['host_time'], after_event=event,
        anchor=dict(entry_event=entry_index, helper_return_event=return_index, el0_event=index),
        prepared=prepared,
        ordinary_states=(entry['actual_saved_state'], helper['before_return_state'],
                         returned_event['after_return_state']),
        registers=registers, memory=memory)
    for name, value in prepared.items():
        if name != 'far':
            expected = int(policy['expected_x18'], 16) if name == 'x18' else value
            require(actual[{'fp': 'x29', 'lr': 'x30'}.get(name, name)] == expected,
                    'actual EL0 register differs from raw prepared state: ' + name)
    require(actual['cpsr'] == prepared_cpsr and actual['cpsr'] & 0x2000001f == 0 and
            actual['pc'] == entered['pc'] == int(context['expected_pc'], 16),
            'ordinary EL0 return PC/status differs')
    return dict(entry_event=entry_index, helper_event=helper_index, helper_return_event=return_index,
                el0_event=index, syscall=context['number'], result=actual['x0'],
                x18_return_policy=policy)


def bind_run(preflight, progress, report, run):
    files = preflight['files']
    require(set(progress['input_identities']) ==
            {'kernel', 'native', 'owned_init', 'probe_build', 'probe_spec', 'pin_file'},
            'unexpected observer input inventory')
    for role, identity in progress['input_identities'].items():
        require(identity == {key: files[role][key] for key in ('path', 'sha256')},
                'observer belongs to another input: ' + role)
    require(progress['observer_sha256'] == files['observer']['sha256'], 'another observer produced the trace')
    require(progress['clock_mode'] == 'instruction-4ns' and progress['full_apple_userspace_claimed'] is False,
            'observer execution scope changed')
    for role in ('kernel', 'loaded_image', 'loader_report', 'seed', 'root_image', 'trust_cache', 'owner_manifest'):
        row = files[role]
        found = [value for value in report['inputs'] if value['path'] == row['path']]
        require(found == [dict(path=row['path'], size=row['bytes'], sha256=row['sha256'])],
                'adapter belongs to another input: ' + role)
    require(report['tools']['qemu']['resolved_binary'] ==
            dict(path=files['qemu']['path'], size=files['qemu']['bytes'], sha256=files['qemu']['sha256']),
            'different actual QEMU binary')
    require(report['adapter']['path'] == files['adapter']['path'] and
            report['adapter']['sha256'] == files['adapter']['sha256'] and
            report['adapter']['unchanged'] is True, 'different fileset adapter')
    for name, role in (('TrustCache', 'trust_cache'), ('OwnerRootManifest', 'owner_manifest')):
        found = [value for value in report['qemu']['firmware_payloads'] if value['name'] == name]
        require(len(found) == 1 and {key: found[0][key] for key in ('path', 'size', 'sha256')} ==
                dict(path=files[role]['path'], size=files[role]['bytes'], sha256=files[role]['sha256']),
                'different firmware payload: ' + name)
    for name in ('progress.json', 'serial.log'):
        path = run / name
        pin = file_pin(path)
        found = [value for value in report['outputs'] if value['path'] == str(path)]
        require(found == [dict(path=str(path), size=pin['bytes'], sha256=pin['sha256'])],
                'raw evidence belongs to another adapter run: ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight', type=Path, required=True)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--preflight-sha256', required=True)
    options = parser.parse_args()
    preflight_path = options.preflight.resolve(strict=True)
    require(sha(preflight_path.read_bytes()) == options.preflight_sha256, 'preflight was not frozen')
    preflight = json.loads(preflight_path.read_text())
    for role, row in preflight['files'].items():
        actual = file_pin(Path(row['path']))
        require(actual['sha256'] == row['sha256'] and actual['bytes'] == row['bytes'], 'changed input: ' + role)
    require(preflight['files']['sealer']['sha256'] == sha(Path(__file__).read_bytes()), 'sealer changed after preflight')
    run = options.run.resolve(strict=True)
    progress = json.loads((run / 'progress.json').read_text())
    report = json.loads((run / 'report.json').read_text())
    serial = (run / 'serial.log').read_bytes()
    bind_run(preflight, progress, report, run)
    gate = bind_gate(Path(preflight['files']['kernel']['path']).read_bytes())
    require(progress.get('x18_gate_contract') == gate and
            progress.get('x18_gate_pending') is None, 'final-return gate contract or completion differs')
    require(progress['status'] == 'actual-checkpoints-and-stopped-registers-captured' and 'error' not in progress,
            'observer did not finish normally')
    require(all(progress[name] is True for name in ('observer_unchanged', 'owned_init_input_unchanged', 'pinned_inputs_unchanged'))
            and progress['guest_bytes_modified'] is False, 'observed inputs changed')
    require(report['input_recheck'] == {'unchanged': True, 'changed_paths': []} and
            report['adapter_inputs_unchanged'] is True, 'adapter input changes')
    require(report['machine'] == 'tb371fc' and report['qemu']['clock_mode'] == 'instruction-4ns', 'board/clock differs')
    require(report['qemu']['reaped'] is True and report['qemu']['exit_code'] == 0, 'owned QEMU not reaped normally')
    require(report['status'] == 'failed' and report['qemu']['stop_reason'] == 'debugger-snapshot-incomplete' and
            report['os_boot_verified'] is False, 'generic full-OS status was relabeled')
    require(progress['events'][-1]['label'] == 'timed-interrupt' and
            not any(event['label'] == '_DebuggerTrapWithState' for event in progress['events']), 'unexpected stop or panic')
    storage, = report['qemu']['storage_devices']
    require(storage['read_only'] is True and storage['lun'] == 0 and storage['bus'] == 'ufs0' and
            storage['sha256'] == preflight['files']['root_image']['sha256'] and
            storage['path'] == preflight['files']['root_image']['path'] and
            storage['size'] == preflight['files']['root_image']['bytes'], 'different UFS root')
    require([item['name'] for item in report['qemu']['firmware_payloads']] == ['TrustCache', 'OwnerRootManifest'],
            'unexpected firmware payload inventory')
    build = json.loads(Path(preflight['files']['probe_build']['path']).read_text())
    init = Path(preflight['files']['owned_init']['path']).read_bytes()
    require(build['executable']['sha256'] == sha(init), 'probe build/Mach-O binding changed')
    result = check_pacga(progress, build, init[0x4000:0x4000 + build['code_bytes']], gate)
    ordinary = [syscall_chain(progress['events'], index, gate)
                for index, event in enumerate(progress['events']) if event['label'] == '_owned_syscall_return']
    require([row['syscall'] for row in ordinary] == [5, 20, 4, 4, 20, 93, 4, 4, 93, 20, 4, 4],
            'actual ordinary syscall sequence changed')
    result['ordinary_raw_state_chains'] = ordinary
    result['x18_gate_contract'] = gate
    result['ordinary_preserve_flag_counts'] = {
        str(flag).lower(): sum(row['x18_return_policy']['preservation_flag'] is flag for row in ordinary)
        for flag in (False, True)}
    require(b'ROUTE_A_PACGA_EL0_COMPLETED cases=0x0000000000000036\r\r\n' in serial,
            'owned probe did not print its actual completion count')
    require(b'ROUTE_A_PACGA_NORMAL_SYSCALL_ERROR' not in serial, 'owned ordinary control failed')
    after = serial.split(b'ROUTE_A_PACGA_EL0_COMPLETED', 1)[1]
    heartbeat = b'ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001\r\r\n'
    require(heartbeat in after, 'PID 1 did not continue after PACGA checks')
    result.update(schema='route-a-owned-pacga-el0-proof-v4', passed=True,
                  preflight_sha256=options.preflight_sha256, observer_sha256=progress['observer_sha256'],
                  progress=file_pin(run / 'progress.json'), generic_report=file_pin(run / 'report.json'),
                  post_battery_heartbeats=after.count(heartbeat),
                  full_original_apple_userspace=False, physical_hardware=False,
                  generic_debugger_endpoint_still_failed=True)
    output = options.output
    with output.open('x') as stream:
        stream.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'passed': True, 'cases': result['completed_cases'],
                      'post_battery_heartbeats': result['post_battery_heartbeats'],
                      'proof': file_pin(output)}, indent=2))


if __name__ == '__main__':
    main()
