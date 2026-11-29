#!/usr/bin/env python3
"""Independently review the sealed boot040 trace, without running a guest."""
import hashlib
import json
from pathlib import Path
import struct

BASE = Path('/work/continuation-20261127-triline-unixnu')
BOOT = BASE / 'xnu-fileset-next-11e00/boot040'
OUT = BASE / 'xnu-uaccess-review-root-11e/boot040-owned-userspace-review.json'
PINS = {
    BOOT / 'progress.json': '3e9cb1e63a0c6a3705d7e30fed13e6ac5e440c7360d3b14f4a1583e35deba68a',
    BOOT / 'report.json': '38af2bc2539f08dcf060cff2f4fd77fd104a7da00a5915b2ac5a5061bff3c2cb',
    BOOT / 'serial.log': '3a54dd16dc080dfbe0c25934d0b39bce295fbe899e0f94dd0ca2dff4d5b787ab',
    BASE / 'xnu-static-init-linux-11e/build01/launchd': '766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path):
    data = path.read_bytes()
    return dict(path=str(path), size=len(data), sha256=hashlib.sha256(data).hexdigest())


def core(event):
    raw = bytes.fromhex(event['raw_core_reply'])
    require(len(raw) == 268, 'unexpected AArch64 core-register reply')
    values = struct.unpack('<33QI', raw)
    names = [f'x{i}' for i in range(31)] + ['sp', 'pc', 'cpsr']
    result = dict(zip(names, values))
    require(all(int(event['registers'][k], 0) == result[k]
                for k in ['x0', 'x1', 'x16', 'sp', 'pc', 'cpsr']), 'decoded live registers disagree')
    return result


def memory(record):
    require(record['status'] == 'complete', 'incomplete memory read')
    raw = bytes.fromhex(record['data_hex'])
    require(len(raw) == record['bytes_read'], 'read length mismatch')
    chunks = record['chunks']
    require(b''.join(bytes.fromhex(c['response']) for c in chunks) == raw, 'memory response differs')
    cursor = int(record['address'], 0)
    for c in chunks:
        require(int(c['address'], 0) == cursor, 'noncontiguous memory chunks')
        require(hashlib.sha256(c['response'].encode()).hexdigest() == c['response_sha256'], 'chunk digest differs')
        cursor += len(bytes.fromhex(c['response']))
    return raw


def saved(record):
    raw = memory(record)
    require(len(raw) >= 296 and struct.unpack_from('<II', raw) == (21, 72), 'saved-state ABI mismatch')
    result = {f'x{i}': struct.unpack_from('<Q', raw, 8 + i * 8)[0] for i in range(31)}
    result.update(sp=struct.unpack_from('<Q', raw, 256)[0], pc=struct.unpack_from('<Q', raw, 264)[0],
                  cpsr=struct.unpack_from('<I', raw, 272)[0], esr=struct.unpack_from('<Q', raw, 288)[0])
    return result


def main():
    require(not OUT.exists(), 'refusing to overwrite an existing review')
    inputs = [identity(path) for path in PINS]
    require(all(i['sha256'] == PINS[Path(i['path'])] for i in inputs), 'sealed input changed')
    progress = json.loads((BOOT / 'progress.json').read_text())
    adapter = json.loads((BOOT / 'report.json').read_text())
    expected_code = (BASE / 'xnu-static-init-linux-11e/build01/launchd').read_bytes()[0x4000:0x41d8]
    require(len(expected_code) == 472, 'owned code size changed')
    events = progress['events']
    calls = []
    writes = []
    for index, event in enumerate(events):
        if event['label'] != '_owned_syscall_return':
            continue
        context = event['syscall_context']
        entry_index = context['inputs']['entry_event_index']
        entry, helper, returned = events[entry_index:index]
        require([e['label'] for e in [entry, helper, returned]] ==
                ['_unix_syscall', '_arm_prepare_syscall_return', '_arm_prepare_syscall_return.return'],
                'unexpected call/return event sequence')
        before = saved(entry['actual_saved_state'])
        after = saved(returned['after_return_state'])
        now, hr, rr = core(event), core(helper), core(returned)
        state = int(entry['actual_saved_state']['address'], 0)
        require(core(entry)['x0'] == hr['x1'] == state == int(returned['after_return_state']['address'], 0),
                'helper used a different saved state')
        require((hr['x3'] & 0xffffffff) == 0 == context['error'], 'nonzero syscall error')
        require(hr['sp'] == rr['sp'] and all(hr[f'x{i}'] == rr[f'x{i}'] for i in range(19, 30)),
                'foreign helper return')
        require(rr['pc'] == hr['x30'], 'helper return did not stop at its actual LR')
        require(before['esr'] == 0x56000080 and (before['cpsr'] & 31) == 0, 'not an EL0 SVC')
        require((now['cpsr'] & 31) == 0 and not(now['cpsr'] & 0x20000000), 'not a successful EL0 return')
        require(before['sp'] == now['sp'] and all(before[f'x{i}'] == now[f'x{i}'] for i in range(19, 30)),
                'foreign user return')
        require(all(after[k] == now[k] for k in ['pc', 'sp', 'x0', 'x1', 'cpsr']), 'live return differs from saved state')
        view = event['owned_init_el0_verification']
        base = int(view['code']['address'], 0)
        offset = now['pc'] - base
        require(memory(view['code']) == expected_code, 'full owned code mismatch')
        require(memory(view['user_instruction']) == expected_code[offset:offset + 4], 'stopped instruction mismatch')
        require(memory(view['svc_instruction']) == expected_code[offset - 4:offset] == bytes.fromhex('011000d4'),
                'SVC instruction mismatch')
        number = before['x16']
        row = dict(entry_event=entry_index, el0_return_event=index, syscall=number, error=0,
                   return_x0=now['x0'], carry=False, user_pc=hex(now['pc']), full_owned_code_verified=True,
                   helper_and_user_contexts_verified=True)
        if number == 5:
            path = view['open_path_after_return']
            require(int(path['address'], 0) == before['x0'] and memory(path).split(b'\0', 1)[0] == b'/dev/console',
                    'wrong open pathname')
            require((before['x1'], before['x2']) == (2, 0) and now['x0'] < 0x80000000, 'wrong open arguments or FD')
            row.update(path='/dev/console', flags=2, mode=0)
        elif number == 20:
            require(now['x0'] == 1, 'actual getpid did not return 1')
        elif number == 4:
            data = memory(view['write_buffer_after_return'])
            require(int(view['write_buffer_after_return']['address'], 0) == before['x1'], 'wrong write buffer')
            require(now['x0'] == before['x2'] == len(data), 'partial or failed write')
            writes.append(data)
            row.update(fd=before['x0'], written_bytes=now['x0'], buffer_snapshot=data.decode('ascii'),
                       buffer_observed_at='actual EL0 return, not syscall entry')
        elif number == 93:
            require(all(before[f'x{i}'] == 0 for i in range(4)) and now['x0'] == 0, 'select failed')
            row.update(post_return_timeval=memory(view['select_timeout_after_return']).hex(),
                       original_timeout_directly_read=False)
        else:
            raise ValueError('unexpected owned syscall')
        calls.append(row)
    require([(c['syscall'], c['return_x0']) for c in calls] ==
            [(5, 0), (20, 1), (4, 30), (4, 17), (93, 0), (20, 1), (4, 36), (4, 17)], 'call sequence changed')
    serial = (BOOT / 'serial.log').read_bytes()
    emitted = b''.join(writes)
    expected = (b'ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001\n'
                b'ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001\n')
    require(emitted == expected and expected.replace(b'\n', b'\r\r\n') in serial, 'actual UART output differs')
    require(events[-2]['label'] == '_unix_syscall' and saved(events[-2]['actual_saved_state'])['x16'] == 93
            and events[-1]['label'] == 'timed-interrupt', 'unexpected bounded terminal state')
    require(not any(e['label'] == '_DebuggerTrapWithState' for e in events), 'observed panic trap')
    require(adapter['qemu']['reaped'] is True and adapter['qemu']['exit_code'] == 0, 'guest process not reaped')
    require(adapter['input_recheck']['unchanged'] is True and progress['pinned_inputs_unchanged'] is True,
            'execution inputs changed')
    require(inputs == [identity(path) for path in PINS], 'input changed during review')
    timers = events[-1]['platform_state']['globals']['_armcpu_timer_interrupts']
    report = dict(schema='route-a-boot040-owned-userspace-root-review-v1', result='qualified-owned-userspace',
                  inputs=inputs, calls=calls, code_bytes=472, user_code_base=hex(base),
                  actual_uart_lines=expected.decode().splitlines(), heartbeat_count=1,
                  uart_line_ending_normalization='exact observed LF to CR CR LF',
                  prior_review_failure='First review rejected actual CR CR LF because it expected CRLF; preserved driver and failure receipt, with no guest or evidence changes',
                  timer_interrupts=struct.unpack('<Q', memory(timers))[0],
                  full_apple_userspace_claimed=False, tb371fc_hardware_qualified=False,
                  long_duration_stability_qualified=False, another_guest_executed=False,
                  original_runner=dict(status=adapter['status'], error=adapter['error'],
                                       userland_execution_observed=adapter['userland_execution_observed'],
                                       qemu_stop_reason=adapter['qemu']['stop_reason'],
                                       termination=adapter['qemu']['termination'],
                                       reaped=True, exit_code=0),
                  qualification='Eight independently decoded real EL0 returns, complete owned code, console FD 0, '
                  'PID 1 before and after one successful select, and actual UART startup plus one heartbeat. '
                  'The generic diagnostic runner remains failed/incomplete and is not relabeled. '
                  'The second select is pending at the bounded stop. Its original timeout is not directly read.')
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(identity(OUT)))


if __name__ == '__main__':
    main()
