"""Read-only owner-root checkpoints and actual EL0 return evidence."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import struct
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from route_a_pacga_el0.x18_return import bind_gate
from route_a_pacga_el0.watch import Watch
from route_a_pacga_el0.fiq_chain import verify_window
from route_a_pacga_el0.verify import registers as raw_registers, memory as raw_memory
import probe_route_a_qemu_entry as entry
import probe_route_a_fileset_entry as adapter
from route_a_fileset_image import header, member, function_starts

INIT_SHA256 = '3c502b9af364479025ccbe8fbc9ef8cc0000d6016c61e67dd3aef2a6c1633909'


def load_input_pins(argv):
    """Require owner-fixed new collection/native pins before the adapter can run."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--observer-input-pins', type=Path, required=True)
    options, remaining = parser.parse_known_args(argv)
    pin_path = options.observer_input_pins.resolve(strict=True)
    pin_bytes = pin_path.read_bytes()
    pins = json.loads(pin_bytes)
    if pins.get('schema') != 'route-a-pacga-el0-inputs-v2':
        raise ValueError('PACGA observer requires its explicit version-2 input-pin schema')
    blobs, identities = {}, {}
    for role in ('kernel', 'native', 'owned_init', 'probe_build', 'probe_spec'):
        row = pins[role]
        if not re.fullmatch('[0-9a-f]{64}', row.get('sha256', '')):
            raise ValueError('owner must replace the missing SHA-256 pin: ' + role)
        path = Path(row['path'])
        if not path.is_absolute():
            raise ValueError('pinned input path must be absolute: ' + role)
        path = path.resolve(strict=True)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != row['sha256']:
            raise ValueError('pinned input mismatch: ' + role)
        blobs[role] = data
        identities[role] = dict(path=str(path), sha256=row['sha256'])
    if identities['owned_init']['sha256'] != INIT_SHA256:
        raise ValueError('PACGA observer requires the exact separately signed owned probe')
    kernel_parser = argparse.ArgumentParser(add_help=False)
    kernel_parser.add_argument('--kernel', type=Path, required=True)
    kernel_options, _ = kernel_parser.parse_known_args(remaining)
    if kernel_options.kernel.resolve(strict=True) != Path(identities['kernel']['path']):
        raise ValueError('adapter --kernel differs from the pinned collection')
    mountroot = pins.get('apfs_mountroot_va', '')
    if not isinstance(mountroot, str) or not re.fullmatch('0x[0-9a-f]+', mountroot):
        raise ValueError('owner must pin the actual retained APFS mountroot VA')
    identities['pin_file'] = dict(path=str(pin_path), sha256=hashlib.sha256(pin_bytes).hexdigest())
    return remaining, identities, blobs, int(mountroot, 16)


remaining_args, input_identities, input_blobs, APFS_MOUNTROOT = load_input_pins(sys.argv[1:])
CLOCK_MODE = (remaining_args[remaining_args.index('--clock-mode') + 1]
              if '--clock-mode' in remaining_args else 'instruction-1ns')
assert CLOCK_MODE in entry.CLOCK_MODES
sys.argv[1:] = remaining_args
kernel = Path(input_identities['kernel']['path'])
raw = input_blobs['kernel']
init_path = Path(input_identities['owned_init']['path'])
init_raw = input_blobs['owned_init']
PROBE_BUILD = Path(input_identities['probe_build']['path'])
PROBE_SPEC = Path(input_identities['probe_spec']['path'])
for role, path, expected in (
    ('probe_build', PROBE_BUILD, '4e5d9499a5c38c19c19814654f009fb2178068486aec9292b0594a179a93a32c'),
    ('probe_spec', PROBE_SPEC, 'dd02eb862ce627681b41d982cea680b71d07fa7968d56f49996bcadb78736f15')):
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
    input_identities[role] = dict(path=str(path), sha256=expected)
probe_build = json.loads(PROBE_BUILD.read_text())
probe_spec = json.loads(PROBE_SPEC.read_text())
assert probe_build['passed'] and probe_build['case_count'] == probe_spec['case_count'] == 54
assert probe_build['code_bytes'] == 3160
init_code = init_raw[0x4000:0x4000 + probe_build['code_bytes']]
assert len(init_code) == 3160
assert hashlib.sha256(init_code).hexdigest() == 'e88765eeab60396d80fac1b24cbebd70f8d3f3f68c5c9df399bca91de7facf9c'
probe_symbols = probe_build['symbols']
INIT_RETURN_OFFSETS = {}
for row in probe_spec['original_darwin_returns']:
    INIT_RETURN_OFFSETS.setdefault(row['number'], []).append(probe_symbols[row['symbol']])
INIT_RETURN_OFFSETS[20].append(probe_symbols['_route_a_pacga_normal_after'])
INIT_RETURN_OFFSETS[93].append(probe_symbols['_route_a_pacga_delay_after'])
INIT_RETURN_OFFSETS = {number: tuple(offsets) for number, offsets in INIT_RETURN_OFFSETS.items()}
CALLEE_SAVED = tuple('x' + str(index) for index in range(19, 30))
collection = header(raw)
native = member(raw, collection, 'com.apple.kernel')
assert APFS_MOUNTROOT in function_starts(raw, member(raw, collection, 'com.apple.filesystems.apfs'))
off, _ = native.commands[2][0]
so, count, st, size = struct.unpack_from('<4I', raw, off + 8)
symbols = {}
for index in range(count):
    string, kind, section, desc, value = struct.unpack_from('<IBBHQ', raw, so + index * 16)
    if kind & 0xe0 or not section:
        continue
    end = raw.find(b'\0', st + string, st + size)
    name = raw[st + string:end].decode()
    symbols.setdefault(name, []).append(value)


def sym(name):
    values = symbols[name]
    assert len(values) == 1, name
    return values[0]


GATE = bind_gate(raw)


def return_matches(context, registers):
    return context['sp'] == registers['sp'] and all(
        context['callee_saved'][key] == registers[key] for key in CALLEE_SAVED)


def bounded(remote, address, size, reason):
    assert size <= 1024 and 0 < address < address + size < 1 << 64
    result = entry.bounded_memory_read(remote, address, size, (address, address + size))
    result['scope'] = reason
    return result


def bounded_code(remote, address, size, reason):
    # Retain the original per-read 1024-byte bound. This exact owned program
    # is longer than the baseline; no arbitrary or unbounded memory is read.
    assert size == len(init_code) == 3160
    chunks = [bounded(remote, address + offset, min(1024, size - offset), reason)
              for offset in range(0, size, 1024)]
    complete = all(chunk['status'] == 'complete' for chunk in chunks)
    return dict(status='complete' if complete else 'partial', address=hex(address),
                requested_bytes=size, chunks=chunks, scope=reason,
                data_hex=''.join(chunk.get('data_hex', '') for chunk in chunks))


def capture(remote, label, stop):
    out = {'label': label, 'stop_reply': stop, 'host_time': time.monotonic()}
    regs = remote.core_registers(out)
    out['registers'] = {key: hex(value) for key, value in regs.items()}
    return out, regs


def stack_capture(remote, registers):
    sp = registers['sp']
    stack = [bounded(remote, sp + n, 1024, 'fixed 4 KiB above actual stopped SP')
             for n in range(0, 4096, 1024)]
    frames, fp = [], registers['x29']
    for _ in range(24):
        if not (sp <= fp < sp + 0x10000 and fp % 16 == 0):
            break
        evidence = bounded(remote, fp, 16, 'actual bounded increasing frame-pointer chain')
        frames.append(evidence)
        if evidence['status'] != 'complete':
            break
        next_fp, lr = struct.unpack('<QQ', bytes.fromhex(evidence['data_hex']))
        evidence.update(next_fp=hex(next_fp), return_address=hex(lr))
        if next_fp <= fp:
            break
        fp = next_fp
    return dict(stack=stack, frames=frames)


RTC_GLOBALS = (('_route_a_qemu_rtc_state', 4), ('_route_a_qemu_rtc_last_error', 4),
               ('_route_a_qemu_rtc_initial_seconds', 4), ('_route_a_qemu_rtc_publication_count', 4),
               ('_route_a_qemu_rtc_mmio', 8))
GIC_GLOBALS = (('_armcpu_registered', 4), ('_armcpu_gic_ready', 4), ('_armcpu_gic_boot', 32),
               ('_armcpu_timer_interrupts', 8), ('_armcpu_core_timer', 32),
               ('_armcpu_ipi_interrupts', 8), ('_armcpu_core_sgi', 32),
               ('_armcpu_irq_phase', 4), ('_armcpu_irq_id', 4))
GENI_GLOBALS = (('_route_a_geni_tx_error', 4), ('_route_a_geni_rx_error', 4),
                ('_route_a_geni_tx_completed', 4), ('_route_a_geni_rx_bytes', 4))
CLOCK_GLOBALS = (('_gPEClockFrequencyInfo', 200), ('_sTimebaseInfo', 8),
                 ('_sched_tick_last_abstime', 8), ('_sched_tick', 4),
                 ('_sched_tick_interval', 4))
UFS_GLOBALS = (('_route_a_ufs_state', 4), ('_route_a_ufs_stage', 4),
               ('_route_a_ufs_error', 4), ('_route_a_ufs_uic_result', 4),
               ('_route_a_ufs_read_calls', 8), ('_route_a_ufs_read_bytes', 8),
               ('_route_a_ufs_iokit_stage', 4), ('_route_a_ufs_iokit_error', 4),
               ('_route_a_ufs_iokit_reads', 8), ('_route_a_ufs_iokit_read_failures', 8))
VERIFIED_GLOBALS = (('_route_a_ufs_verified_state', 4), ('_route_a_ufs_verified_status', 4),
                    ('_route_a_ufs_verified_blocks', 8), ('_route_a_ufs_integrity_failures', 8),
                    ('_route_a_ufs_verified_io_failures', 8),
                    ('_route_a_ufs_manifest_source', 4), ('_route_a_ufs_manifest_stage', 4),
                    ('_route_a_ufs_manifest_bytes', 8), ('_route_a_ufs_manifest_copied_bytes', 8),
                    ('_route_a_ufs_manifest_physical', 8))
OWNER_GLOBALS = tuple((name, 4) for name in (
    '_native_owner_root_apple_autherr', '_native_owner_root_decision',
    '_native_owner_root_readonly', '_native_owner_root_trust_enabled',
    '_native_owner_root_accepted', '_native_owner_root_mount_device',
    '_native_owner_root_selected_device', '_route_a_ufs_owner_query_device',
    '_route_a_ufs_owner_query_matches', '_route_a_ufs_owner_query_depth',
    '_route_a_ufs_owner_query_accepted', '_rootdev'))
PLATFORM_GLOBALS = tuple(('_armdt_platform_' + name, 4) for name in (
    'configured', 'child_count', 'cpu_count', 'bus_count', 'defaults_count', 'nvram_proxy', 'device_count'))


def platform_state(remote):
    result = {'globals': {}}
    for name, width in (RTC_GLOBALS + GIC_GLOBALS + PLATFORM_GLOBALS + GENI_GLOBALS + CLOCK_GLOBALS +
                        UFS_GLOBALS + VERIFIED_GLOBALS + OWNER_GLOBALS):
        item = bounded(remote, sym(name), width, 'actual linked platform global ' + name)
        result['globals'][name] = item
        if item['status'] == 'complete':
            data = bytes.fromhex(item['data_hex'])
            item['u32_values'] = list(struct.unpack('<' + 'I' * (width // 4), data))
            if width == 8:
                item['u64_value'] = int.from_bytes(data, 'little')
    address = sym('_route_a_ufs_owner_query_uuid')
    result['owner_query_uuid'] = entry.bounded_memory_read(remote, address, 37,
        (address, address + 37), c_string=True)
    cell = result['globals']['_route_a_qemu_rtc_mmio']
    if cell['status'] == 'complete' and cell['u64_value']:
        base = cell['u64_value']
        result['pl031_registers'] = {}
        for offset in (0, 0x0c, 0x10, 0xfe0, 0xfe4, 0xfe8, 0xfec, 0xff0, 0xff4, 0xff8, 0xffc):
            result['pl031_registers'][hex(offset)] = bounded(remote, base + offset, 4,
                'actual validated PL031 mapping; read-only data/control/mask/ID register')
    return result


def pthread_state(remote):
    result = {name: bounded(remote, sym(name), 8, 'actual readonly-late pthread global')
              for name in ('_pthread_functions', '_pthread_kern')}
    pointer = result['_pthread_functions']
    if pointer['status'] == 'complete':
        address = int.from_bytes(bytes.fromhex(pointer['data_hex']), 'little')
        if address:
            result['function_table_prefix'] = bounded(remote, address, 128,
                'registered provider table version and first callbacks')
    return result


def syscall_state(remote, address):
    # Actual prepared assym.s: ARM_SAVED_STATE64=21, COUNT=72, SS64_PC=264.
    # Read the header plus precisely 72 words, not an assumed foreign ABI.
    evidence = bounded(remote, address, 8 + 72 * 4, 'actual ARM64 syscall saved state')
    if evidence['status'] != 'complete':
        return evidence
    data = bytes.fromhex(evidence['data_hex'])
    flavor, count = struct.unpack_from('<II', data)
    evidence.update(flavor=flavor, count=count)
    if (flavor, count) != (21, 72):
        return evidence
    values = struct.unpack_from('<29Q', data, 8)
    evidence['saved'] = {f'x{i}': hex(value) for i, value in enumerate(values)}
    for name, offset in (('fp', 240), ('lr', 248), ('sp', 256), ('pc', 264), ('far', 280)):
        evidence['saved'][name] = hex(struct.unpack_from('<Q', data, offset)[0])
    cpsr, = struct.unpack_from('<I', data, 272)
    esr, = struct.unpack_from('<Q', data, 288)
    number = (values[16] if values[16] else values[0]) & 0xffff
    evidence.update(syscall_number=number, cpsr=hex(cpsr), esr=hex(esr),
                    saved_el0=(cpsr & 0x1f) == 0, carry=bool(cpsr & 0x20000000))
    return evidence


def user_context(state):
    saved = state['saved']
    return dict(sp=int(saved['sp'], 16), callee_saved={
        key: int(saved['fp' if key == 'x29' else key], 16) for key in CALLEE_SAVED})


def owned_candidate(state, known_base):
    """EL1 may register a candidate but must not read or claim user text."""
    evidence = dict(eligible=False, verified=False, verification='deferred-until-actual-el0', reads=[])
    number = state.get('syscall_number')
    if (not state.get('saved_el0') or number not in INIT_RETURN_OFFSETS or
        int(state['saved']['x16'], 16) != number or int(state['esr'], 16) != 0x56000080):
        return evidence
    pc = int(state['saved']['pc'], 16)
    bases = ([known_base] if known_base is not None else
             [pc - offset for offset in INIT_RETURN_OFFSETS[number]])
    bases = [base for base in bases if 0 < base < base + len(init_code) < 1 << 63 and
             base % 4096 == 0 and pc - base in INIT_RETURN_OFFSETS[number]]
    if len(bases) != 1:
        evidence['reason'] = 'no unique page-aligned owned SVC candidate'
        return evidence
    base = bases[0]
    offset = pc - base
    if init_code[offset - 4:offset] != bytes.fromhex('011000d4'):
        raise ValueError('pinned owned SVC whitelist differs from the pinned code')
    evidence.update(eligible=True, code_base=hex(base), post_svc_pc=hex(pc),
                    saved_pc_offset=hex(offset), number=number)
    return evidence


def capture_syscall_input(state, known_base, event_index):
    candidate = owned_candidate(state, known_base)
    item = dict(candidate=candidate, entry_event_index=event_index)
    if not candidate['eligible']:
        return item
    saved = state['saved']
    number = state['syscall_number']
    item.update(number=number, entry_saved=saved.copy(), user_context=user_context(state))
    if number == 5:
        item['open_arguments'] = dict(path_pointer=saved['x0'],
            flags=int(saved['x1'], 16), mode=int(saved['x2'], 16), path_verified=False)
    elif number == 4:
        item['write_arguments'] = dict(fd=int(saved['x0'], 16), buffer_pointer=saved['x1'],
            length=int(saved['x2'], 16), buffer_verified=False)
    elif number == 93:
        item['select_arguments'] = dict(nfds=int(saved['x0'], 16),
            readfds=saved['x1'], writefds=saved['x2'], exceptfds=saved['x3'],
            timeout_pointer=saved['x4'], original_timeout_verified=False)
    return item


def helper_input_matches(item, state):
    if not item or not item['candidate']['eligible'] or not state.get('saved_el0'):
        return False
    saved = state['saved']
    return (state['syscall_number'] == item['number'] and
            saved['pc'] == item['entry_saved']['pc'] and
            saved['x16'] == item['entry_saved']['x16'] and
            user_context(state) == item['user_context'])


def prepare_user_return(item, state, error):
    """Called only after the helper's SP/callee-saved matched real return."""
    if not item or not item['candidate']['eligible'] or not state.get('saved_el0'):
        return None
    if (state['syscall_number'] != item['number'] or
        state['saved']['x16'] != item['entry_saved']['x16'] or
        user_context(state) != item['user_context']):
        return None
    post_pc = int(item['candidate']['post_svc_pc'], 16)
    expected_pc = post_pc - 4 if error == -1 else post_pc
    if int(state['saved']['pc'], 16) != expected_pc:
        return None
    return dict(number=item['number'], error=error, inputs=item,
        candidate=item['candidate'], expected_pc=hex(expected_pc),
        restart=error == -1, special_return='ERESTART' if error == -1 else
        'EJUSTRETURN' if error == -2 else None,
        after_saved=state['saved'].copy(), after_carry=state['carry'],
        **user_context(state))


def verify_user_return(remote, registers, context):
    """Read owned user bytes only at a context-matched actual AArch64 EL0 stop."""
    evidence = dict(verified=False, returned_to_el0=(registers['cpsr'] & 0x1f) == 0,
                    carry=bool(registers['cpsr'] & 0x20000000))
    if not evidence['returned_to_el0'] or not return_matches(context, registers):
        return evidence
    pc = registers['pc']
    base = int(context['candidate']['code_base'], 16)
    post_pc = int(context['candidate']['post_svc_pc'], 16)
    if (pc != int(context['expected_pc'], 16) or base % 4096 or
        post_pc - base not in INIT_RETURN_OFFSETS[context['number']] or
        pc != post_pc - (4 if context['restart'] else 0)):
        return evidence
    evidence['code'] = bounded_code(remote, base, len(init_code),
        'all 3160 pinned owned-probe code bytes at the actual EL0 PIE address')
    evidence['user_instruction'] = bounded(remote, pc, 4, 'actual EL0 stopped instruction')
    evidence['svc_instruction'] = bounded(remote, post_pc - 4, 4, 'actual owned syscall SVC instruction')
    exact = (evidence['code']['status'] == 'complete' and
        bytes.fromhex(evidence['code']['data_hex']) == init_code and
        evidence['user_instruction']['status'] == 'complete' and
        bytes.fromhex(evidence['user_instruction']['data_hex']) == init_code[pc-base:pc-base+4] and
        evidence['svc_instruction']['status'] == 'complete' and
        bytes.fromhex(evidence['svc_instruction']['data_hex']) == bytes.fromhex('011000d4'))
    evidence.update(verified=exact, code_base=hex(base),
                    matches_owned_instruction=exact, post_svc_offset=hex(post_pc-base))
    if not exact:
        return evidence
    error = context['error']
    evidence['saved_return_matches_actual'] = (
        registers['x0'] == int(context['after_saved']['x0'], 16) and
        evidence['carry'] == context['after_carry'])
    evidence['ordinary_return_verified'] = evidence['saved_return_matches_actual'] and (
        (error == 0 and not evidence['carry']) or
        (error > 0 and evidence['carry'] and registers['x0'] == error))
    evidence['special_return'] = context['special_return']
    if context['restart']:
        return evidence  # This is a retry at SVC, not a completed syscall.
    inputs = context['inputs']
    if context['number'] == 5:
        args = inputs['open_arguments']
        address = int(args['path_pointer'], 16)
        if 0 < address < address + 64 < 1 << 63:
            path = entry.bounded_memory_read(remote, address, 64,
                (address, address + 64), c_string=True)
            path['scope'] = 'same saved open pathname pointer, observed after return at actual EL0'
            evidence['open_path_after_return'] = path
            evidence['console_open_verified'] = (
                evidence['ordinary_return_verified'] and error == 0 and
                registers['x0'] < 1 << 31 and args['flags'] == 2 and args['mode'] == 0 and
                path.get('status') == 'complete' and path.get('nul_terminated') is True and
                path.get('nul_offset') == len(b'/dev/console') and
                bytes.fromhex(path.get('data_hex', ''))[:13] == b'/dev/console\0')
    elif context['number'] == 4:
        args = inputs['write_arguments']
        address, width = int(args['buffer_pointer'], 16), args['length']
        if 0 < width <= 128 and 0 < address < address + width < 1 << 63:
            evidence['write_buffer_after_return'] = bounded(remote, address, width,
                'same saved write buffer; actual EL0 return snapshot, not an entry read')
    elif context['number'] == 93:
        address = int(inputs['select_arguments']['timeout_pointer'], 16)
        evidence['original_select_timeout_verified'] = False
        if 0 < address < address + 16 < 1 << 63:
            evidence['select_timeout_after_return'] = bounded(remote, address, 16,
                'post-return timeval may be modified; does not establish original timeout')
    return evidence


old_request = entry.Remote.request


def timed_request(self, command):
    if command != 'c':
        return old_request(self, command)
    def stop():
        self.connection.sendall(b'\x03')
    timer = threading.Timer(max(0.01, self.deadline - 12 - time.monotonic()), stop)
    timer.daemon = True
    timer.start()
    try:
        return old_request(self, command)
    finally:
        timer.cancel()


entry.Remote.request = timed_request


def observe(remote, target, window, record):
    names = ('_bsd_init', '_bsdinit_task', '_load_init_program', '_vfs_mountroot', '_vfsinit',
             '_native_apfs_probe_checkpoint', '_load_static_trust_cache', '_trust_cache_runtime_init',
             '_IOKitInitializeTime', '_RouteAQemuRTCInitialize', '_clock_initialize_calendar',
             '_execve', '_exec_mach_imgact', '_load_machfile', '_unix_syscall', '_arm_prepare_syscall_return',
             '_pthread_kext_register', '_pthread_init', '_vfs_fsadd',
             '_ml_unsafe_kernel_text', '_dtrace_sdt_probes_restricted',
             '_RouteATb371fcUfsOpen', '_RouteATb371fcUfsBlockPublish',
             '_RouteATb371fcUfsIokitRoot', '_RouteATb371fcUfsRead',
             '_RouteATb371fcUfsVerifiedOpen', '_RouteATb371fcUfsVerifiedRead', '_vr_open',
             '_native_verified_block_root_authorized',
             '_IOFindBSDRoot', '_mdevadd', '_mdevlookup', '_VFS_MOUNT',
             '__ZN13ArmDTPlatform9configureEP9IOService', '__ZN6ArmCpu5startEP9IOService')
    names += ('_native_owner_root_checkpoint', '_native_owner_root_accepted_checkpoint')
    watches = {sym(name): name for name in names}
    watches[APFS_MOUNTROOT] = '_retained_apfs_mountroot'
    watches[int(target['va'], 16)] = '_DebuggerTrapWithState'
    output = Path(sys.argv[sys.argv.index('--output') + 1])
    result = dict(events=[], diagnostic_only=True, guest_bytes_modified=False,
                  clock_mode=CLOCK_MODE, full_apple_userspace_claimed=False,
                  owned_init_el0_observed=False, owned_pid1_syscall_verified=False,
                  console_open_verified=False,
                  input_identities=input_identities,
                  observer_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    installed = set()
    paused = True
    pending_returns = {}
    known_code_base = None
    pacga_pending = None
    pacga_signatures = {}
    pacga_group_operands = {}
    result['pacga'] = dict(started=False, cases=[], normal_getpid_verified=False,
                           delay_verified=False, source_code_unchanged=False,
                           private_key_read=False, numeric_signature_oracle=False)
    result['x18_gate_contract'] = GATE
    user_returns = {}
    syscall_inputs = {}
    visits = {}
    record.update(verified=False, status='progress-observing')

    def add_watch(address, name):
        assert address not in watches, (hex(address), name)
        assert remote.request(f'Z1,{address:x},4') == 'OK'
        watches[address] = name
        installed.add(address)

    gate_watch = Watch(remote, GATE, watches, installed, add_watch, capture, syscall_state, bounded)

    try:
        for address in watches:
            assert remote.request(f'Z1,{address:x},4') == 'OK'
            installed.add(address)
        for _ in range(512):
            paused = False
            stopped = gate_watch.resume()
            paused = stopped.startswith(('T05', 'S05', 'T02', 'S02'))
            assert paused, stopped
            registers = remote.core_registers({})
            pc = registers['pc']
            name = watches.get(pc, 'timed-interrupt' if stopped.startswith(('T02', 'S02')) else 'unexpected-stop')
            if gate_watch.handle(pc, name, stopped):
                paused = True
                continue
            return_context = None
            user_return_context = None
            if name == '_function_return':
                matching = [context for context in pending_returns[pc] if return_matches(context, registers)]
                assert len(matching) <= 1, 'ambiguous return context'
                if matching:
                    return_context = matching[0]
                    pending_returns[pc].remove(return_context)
                    name = return_context['name'] + '.return'
                else:
                    name = '_foreign_return_site'
            if name == '_owned_syscall_return':
                matching = [context for context in user_returns[pc]
                    if (registers['cpsr'] & 0x1f) == 0 and return_matches(context, registers)]
                assert len(matching) <= 1, 'ambiguous actual EL0 return context'
                if matching:
                    user_return_context = matching[0]
                    user_returns[pc].remove(user_return_context)
                else:
                    name = '_foreign_user_return_site'
            event, registers = capture(remote, name, stopped)
            result['events'].append(event)
            visits[name] = visits.get(name, 0) + 1
            if return_context:
                event['return_context_verified'] = True
                event['entry_sp'] = hex(return_context['sp'])
                event['entry_callee_saved'] = {key: hex(value)
                    for key, value in return_context['callee_saved'].items()}
            elif name == '_foreign_return_site':
                event['return_context_verified'] = False
                event['pending_calls_preserved'] = [dict(name=context['name'], sp=hex(context['sp']))
                    for context in pending_returns[pc]]
            elif name == '_foreign_user_return_site':
                event['user_return_context_verified'] = False
                event['pending_user_calls_preserved'] = [dict(number=context['number'],
                    entry_event_index=context['inputs']['entry_event_index'], sp=hex(context['sp']))
                    for context in user_returns[pc]]
            if name in ('_IOKitInitializeTime', '_RouteAQemuRTCInitialize', '_RouteAQemuRTCGetUTC',
                        '_clock_initialize_calendar', '_vfs_mountroot', '_exec_mach_imgact', '_load_machfile',
                        '_arm_prepare_syscall_return', '_pthread_kext_register', '_pthread_init', '_vfs_fsadd',
                        '_ml_unsafe_kernel_text', '_dtrace_sdt_probes_restricted',
                        '_RouteATb371fcUfsOpen', '_RouteATb371fcUfsBlockPublish',
             '_RouteATb371fcUfsIokitRoot', '_RouteATb371fcUfsRead',
             '_RouteATb371fcUfsVerifiedOpen', '_RouteATb371fcUfsVerifiedRead', '_vr_open',
             '_native_verified_block_root_authorized',
             '_IOFindBSDRoot', '_mdevadd', '_mdevlookup', '_VFS_MOUNT', '_retained_apfs_mountroot',
                        '__ZN13ArmDTPlatform9configureEP9IOService', '__ZN6ArmCpu5startEP9IOService'):
                returning = registers['x30']
                assert any(s['initprot'] & 4 and s['va'] <= returning < s['va'] + s['filesize']
                           for s in collection.segments)
                pending_context = dict(name=name, sp=registers['sp'],
                    callee_saved={key: registers[key] for key in CALLEE_SAVED},
                    arguments={f'x{i}': registers[f'x{i}'] for i in range(8)})
                pending_returns.setdefault(returning, []).append(pending_context)
                if returning in watches:
                    assert watches[returning] == '_function_return', 'return watch conflicts with entry watch'
                else:
                    add_watch(returning, '_function_return')
                event['return_watch'] = dict(address=hex(returning), entry_sp=hex(registers['sp']),
                    callee_saved={key: hex(value) for key, value in pending_context['callee_saved'].items()})
            if name in ('_ml_unsafe_kernel_text', '_ml_unsafe_kernel_text.return',
                        '_dtrace_sdt_probes_restricted', '_dtrace_sdt_probes_restricted.return'):
                event['text_protection_state'] = {key: bounded(remote, sym(key), 1,
                    'actual firmware-initialized text-protection declaration')
                    for key in ('__unsafe_kernel_text_initialized', '__unsafe_kernel_text')}
            if name in ('_RouteATb371fcUfsOpen.return', '_RouteATb371fcUfsBlockPublish.return',
                        '_RouteATb371fcUfsIokitRoot.return', '_RouteATb371fcUfsRead.return'):
                event['ufs_errno'] = registers['x0'] & 0xffffffff
                event['platform_state'] = platform_state(remote)
                if name == '_RouteATb371fcUfsOpen.return' and event['ufs_errno'] == 0:
                    event['ufs_media'] = bounded(remote, return_context['arguments']['x0'], 24,
                        'actual UFS capacity returned through the native C ABI')
            if name in ('_RouteATb371fcUfsVerifiedOpen.return', '_RouteATb371fcUfsVerifiedRead.return',
                        '_vr_open.return', '_native_verified_block_root_authorized.return'):
                event['verified_return_int32'] = struct.unpack('<i', struct.pack('<I', registers['x0'] & 0xffffffff))[0]
                event['platform_state'] = platform_state(remote)
                event['entry_arguments'] = {key: hex(value) for key, value in return_context['arguments'].items()}
            if name in ('_native_owner_root_checkpoint', '_native_owner_root_accepted_checkpoint'):
                event['owner_checkpoint_arguments'] = dict(
                    apple_auth_errno=registers['x0'] & 0xffffffff,
                    owner_decision=registers['x1'] & 0xffffffff)
                if name == '_native_owner_root_checkpoint':
                    event['owner_checkpoint_arguments']['mount_device'] = registers['x2'] & 0xffffffff
                event['platform_state'] = platform_state(remote)
            if name in ('_IOFindBSDRoot.return', '_RouteATb371fcUfsIokitRoot.return'):
                arguments = return_context['arguments']
                capacity = arguments['x1'] & 0xffffffff
                event['root_name_capacity'] = capacity
                if arguments['x0'] and 0 < capacity <= 64:
                    address = arguments['x0']
                    event['root_name'] = entry.bounded_memory_read(remote, address, capacity,
                        (address, address + capacity), c_string=True)
                for key, register in (('root_device', 'x2'), ('root_flags', 'x3')):
                    if arguments[register]:
                        event[key] = bounded(remote, arguments[register], 4,
                            'actual matched IOFindBSDRoot output ' + key)
            if name in ('_RouteATb371fcUfsBlockPublish.return', '_RouteATb371fcUfsIokitRoot.return'):
                register = 'x0' if name == '_RouteATb371fcUfsBlockPublish.return' else 'x4'
                address = return_context['arguments'][register]
                event['service_pointer_output'] = bounded(remote, address, 8,
                    'actual provider/root IOService pointer output cell')
                cell = event['service_pointer_output']
                if event['ufs_errno'] == 0 and cell['status'] == 'complete':
                    service = int.from_bytes(bytes.fromhex(cell['data_hex']), 'little')
                    event['service_object_nonnull'] = service != 0
                    if service:
                        event['service_object_prefix'] = bounded(remote, service, 16,
                            'actual published IOService object prefix including ordinary vtable pointer')
            if name in ('_retained_apfs_mountroot.return', '_VFS_MOUNT.return', '_vfs_mountroot.return'):
                event['filesystem_errno_int32'] = struct.unpack('<i', struct.pack('<I', registers['x0'] & 0xffffffff))[0]
            if name == '_pthread_kext_register':
                event['pthread_state'] = pthread_state(remote)
                event['provider_function_table'] = bounded(remote, registers['x0'], 1016,
                    'actual original pthread version-zero table passed to native registration')
                event['callback_output_before'] = bounded(remote, registers['x1'], 8,
                    'actual provider callback-storage pointer before registration')
            if name == '_pthread_kext_register.return':
                event['pthread_state'] = pthread_state(remote)
                event['callback_output_after'] = bounded(remote, return_context['arguments']['x1'], 8,
                    'actual provider callback-storage pointer after void registration')
                event['registration_returns_void'] = True
            if name in ('_pthread_init', '_pthread_init.return'):
                event['pthread_state'] = pthread_state(remote)
            if name == '_vfs_fsadd':
                event['vfs_fsentry'] = bounded(remote, registers['x0'], 64,
                    'actual native vfs_fsentry argument, source ABI size 64')
                event['vfs_handle_before'] = bounded(remote, registers['x1'], 8,
                    'actual vfs_fsadd output-handle storage before call')
            if name == '_vfs_fsadd.return':
                event['vfs_error'] = registers['x0'] & 0xffffffff
                event['vfs_handle_after'] = bounded(remote, return_context['arguments']['x1'], 8,
                    'actual vfs_fsadd output-handle storage after call')
            if name in ('__ZN13ArmDTPlatform9configureEP9IOService.return', '__ZN6ArmCpu5startEP9IOService.return'):
                event['platform_state'] = platform_state(remote)
            if name == '_RouteAQemuRTCInitialize.return':
                event['platform_state'] = platform_state(remote)
                add_watch(sym('_RouteAQemuRTCGetUTC'), '_RouteAQemuRTCGetUTC')
            if name == '_RouteAQemuRTCGetUTC.return':
                utc_arguments = (return_context['arguments']['x0'], return_context['arguments']['x1'])
                event['utc_outputs'] = [bounded(remote, address, width, 'actual PE UTC output pointer')
                                        for address, width in zip(utc_arguments, (8, 4))]
            if name in ('_IOKitInitializeTime.return', '_clock_initialize_calendar.return',
                        '_native_apfs_probe_checkpoint', 'timed-interrupt', 'unexpected-stop', '_DebuggerTrapWithState'):
                event['platform_state'] = platform_state(remote)
                event['pthread_state'] = pthread_state(remote)
            if name == '_native_apfs_probe_checkpoint':
                event['apfs_status'] = {key: bounded(remote, sym(key), width, 'actual APFS probe global')
                    for key, width in (('_native_apfs_load_status', 4), ('_native_apfs_registered', 4),
                                       ('_native_apfs_vfsops', 8))}
            if name == '_unix_syscall':
                state = event['actual_saved_state'] = syscall_state(remote, registers['x0'])
                inputs = capture_syscall_input(state, known_code_base, len(result['events']) - 1)
                event['owned_init_candidate'] = inputs['candidate']
                event['saved_syscall_inputs'] = inputs
                syscall_inputs[registers['x0']] = inputs
            if name == '_arm_prepare_syscall_return':
                address = registers['x1']
                inputs = syscall_inputs.pop(address, None)
                state = event['before_return_state'] = syscall_state(remote, address)
                matched = helper_input_matches(inputs, state)
                pending_context['syscall_inputs'] = inputs if matched else None
                event['helper_input_context_verified'] = matched
                event['helper_arguments'] = dict(state=hex(address),
                    error_int32=struct.unpack('<i', struct.pack('<I', registers['x3'] & 0xffffffff))[0])
            if name == '_arm_prepare_syscall_return.return':
                helper_context = dict(state=return_context['arguments']['x1'],
                    error=struct.unpack('<i', struct.pack('<I', return_context['arguments']['x3'] & 0xffffffff))[0],
                    inputs=return_context['syscall_inputs'])
                state = event['after_return_state'] = syscall_state(remote, helper_context['state'])
                event['actual_error'] = helper_context['error']
                context = prepare_user_return(helper_context['inputs'], state, helper_context['error'])
                event['deferred_user_return_registered'] = context is not None
                if context is not None:
                    address = int(context['expected_pc'], 16)
                    user_returns.setdefault(address, []).append(context)
                    event['deferred_user_return'] = context
                    gate_watch.arm('ordinary',
                        dict(entry_event=context['inputs']['entry_event_index'],
                             helper_return_event=len(result['events']) - 1),
                        int(context['expected_pc'], 16), context['sp'],
                        int(state['esr'], 16), int(state['cpsr'], 16),
                        saved={key: int(value, 16) for key, value in state['saved'].items()},
                        frame_address=helper_context['state'])
                    if address in watches:
                        assert watches[address] == '_owned_syscall_return', 'user return watch conflict'
                    else:
                        add_watch(address, '_owned_syscall_return')
            if name == '_owned_syscall_return':
                context = user_return_context
                event['syscall_context'] = context
                event['x18_return_gate'] = gate_watch.finish('ordinary', len(result['events']) - 1)
                event['user_return_context_verified'] = True
                evidence = event['owned_init_el0_verification'] = verify_user_return(remote, registers, context)
                if evidence['verified']:
                    known_code_base = int(evidence['code_base'], 16)
                    result['owned_init_el0_observed'] = True
                    if not result['pacga']['started']:
                        result['pacga']['started'] = True
                        add_watch(known_code_base + probe_build['sites'][0]['offset'], '_owned_pacga_pre')
                    if pc == known_code_base + probe_symbols['_route_a_pacga_normal_after']:
                        assert result['pacga'].get('normal_pre_event') is not None
                        assert context['number'] == 20 and context['error'] == 0
                        assert evidence['ordinary_return_verified'] and registers['x0'] == 1
                        assert registers['x18'] == 0
                        result['pacga']['normal_getpid_verified'] = True
                        result['pacga']['normal_post_event'] = len(result['events']) - 1
                    if pc == known_code_base + probe_symbols['_route_a_pacga_delay_after']:
                        assert result['pacga']['normal_getpid_verified']
                        assert result['pacga'].get('delay_pre_event') is not None
                        assert context['number'] == 93 and context['error'] == 0
                        assert evidence['ordinary_return_verified'] and registers['x0'] == 0
                        result['pacga']['delay_verified'] = True
                        result['pacga']['delay_post_event'] = len(result['events']) - 1
                    if (context['number'] == 20 and context['error'] == 0 and
                        evidence.get('ordinary_return_verified') and registers['x0'] == 1):
                        result['owned_pid1_syscall_verified'] = True
                    if evidence.get('console_open_verified'):
                        result['console_open_verified'] = True
            if name == '_owned_pacga_pre':
                index = len(result['pacga']['cases'])
                assert pacga_pending is None and index < len(probe_build['sites'])
                site = probe_build['sites'][index]
                assert registers['cpsr'] & 0x1f == 0
                assert pc == known_code_base + site['offset']
                assert registers['cpsr'] & 0xf0000000 == site['nzcv']
                instruction = event['pacga_instruction'] = bounded(remote, pc, 8, 'actual PACGA SVC and following direct branch')
                case_id = event['pacga_case_id'] = bounded(remote, registers['sp'] + 0x400, 8, 'owned current-case cell at actual EL0 SP')
                assert instruction['status'] == case_id['status'] == 'complete'
                assert bytes.fromhex(instruction['data_hex']) == init_code[site['offset']:site['offset'] + 8]
                assert int.from_bytes(bytes.fromhex(case_id['data_hex']), 'little') == index
                assert int.from_bytes(bytes.fromhex(instruction['data_hex'])[:4], 'little') == int(site['svc_word'], 16)
                value = 0 if site['rn'] == 31 else registers['x' + str(site['rn'])]
                modifier = registers['sp'] if site['rm'] == 31 else registers['x' + str(site['rm'])]
                operands = value, modifier
                previous = pacga_group_operands.setdefault(site['group'], operands)
                assert previous == operands, 'declared equality group has different actual operands'
                if index == len(probe_build['sites']) - 1:
                    assert result['pacga']['normal_getpid_verified'] and result['pacga']['delay_verified']
                pacga_pending = dict(index=index, registers=registers.copy(),
                    event_index=len(result['events']) - 1, operands=operands)
                event['pacga_stage'] = dict(stage='pre', index=index, name=site['name'],
                    value=hex(value), modifier=hex(modifier))
                gate_watch.arm('pacga',
                    dict(pre_event=len(result['events']) - 1, case_index=index),
                    pc + 4, registers['sp'],
                    0x56000000 | (int(site['svc_word'], 16) >> 5 & 0xffff),
                    registers['cpsr'], before=registers.copy(), destination=site['rd'],
                    post_pc=known_code_base + site['post_offset'])
                add_watch(known_code_base + site['post_offset'], '_owned_pacga_post')
            elif name == '_owned_pacga_post':
                assert pacga_pending is not None
                event['x18_return_gate'] = gate_watch.finish('pacga', len(result['events']) - 1)
                index = pacga_pending['index']
                site = probe_build['sites'][index]
                before = pacga_pending['registers']
                returned, window = verify_window(event['x18_return_gate'], gate=GATE,
                    expected_pc=before['pc'] + 4,
                    post_pc=known_code_base + site['post_offset'], expected_sp=before['sp'],
                    expected_esr=0x56000000 | (int(site['svc_word'], 16) >> 5 & 0xffff),
                    before_time=result['events'][pacga_pending['event_index']]['host_time'],
                    post_event=event,
                    anchor=dict(pre_event=pacga_pending['event_index'], case_index=index,
                                el0_event=len(result['events']) - 1),
                    registers=raw_registers, memory=raw_memory)
                assert registers['cpsr'] & 0x1f == 0
                assert pc == known_code_base + site['post_offset']
                assert registers['sp'] == before['sp']
                assert (registers['cpsr'] ^ before['cpsr']) & 0xf0000000 == 0
                unchanged = [reg for reg in range(31) if reg != site['rd']]
                assert all(returned['x' + str(reg)] == before['x' + str(reg)] for reg in unchanged)
                observed = None if site['rd'] == 31 else returned['x' + str(site['rd'])]
                if observed is not None:
                    assert observed & 0xffffffff == 0
                    previous = pacga_signatures.setdefault(pacga_pending['operands'], observed)
                    assert observed == previous
                row = dict(index=index, name=site['name'],
                    pre_event=pacga_pending['event_index'], post_event=len(result['events']) - 1,
                    value=hex(pacga_pending['operands'][0]), modifier=hex(pacga_pending['operands'][1]),
                    destination=site['rd'], signature=None if observed is None else hex(observed),
                    unchanged_gprs=unchanged, sp_unchanged=True, nzcv_unchanged=True,
                    return_window=window)
                result['pacga']['cases'].append(row)
                event['pacga_stage'] = dict(stage='post', index=index)
                pacga_pending = None
                if index + 1 < len(probe_build['sites']):
                    add_watch(known_code_base + probe_build['sites'][index + 1]['offset'], '_owned_pacga_pre')
                else:
                    complete_code = event['pacga_final_code'] = bounded_code(remote, known_code_base, len(init_code), 'complete owned code at the last actual EL0 PACGA return')
                    assert complete_code['status'] == 'complete' and bytes.fromhex(complete_code['data_hex']) == init_code
                    result['pacga']['source_code_unchanged'] = True
                if index == len(probe_build['sites']) - 2:
                    add_watch(known_code_base + probe_symbols['_route_a_pacga_normal_svc'], '_owned_pacga_normal_pre')
                    add_watch(known_code_base + probe_symbols['_route_a_pacga_delay_svc'], '_owned_pacga_delay_pre')
            elif name in ('_owned_pacga_normal_pre', '_owned_pacga_delay_pre'):
                assert registers['cpsr'] & 0x1f == 0
                assert len(result['pacga']['cases']) == len(probe_build['sites']) - 1
                instruction = event['ordinary_instruction'] = bounded(remote, pc, 4, 'actual ordinary Darwin SVC control')
                assert instruction['status'] == 'complete' and bytes.fromhex(instruction['data_hex']) == bytes.fromhex('011000d4')
                if name == '_owned_pacga_normal_pre':
                    assert registers['x16'] == 20 and registers['x18'] == 0x1818
                    result['pacga']['normal_pre_event'] = len(result['events']) - 1
                else:
                    assert result['pacga']['normal_getpid_verified']
                    assert registers['x16'] == 93 and all(registers['x' + str(i)] == 0 for i in range(4))
                    assert registers['x4'] == registers['sp'] + 0x600
                    timeout = event['original_delay_timeval'] = bounded(remote, registers['x4'], 16, 'actual select timeval before SVC')
                    assert timeout['status'] == 'complete' and struct.unpack('<qii', bytes.fromhex(timeout['data_hex'])) == (5, 0, 0)
                    result['pacga']['delay_pre_event'] = len(result['events']) - 1
            if name == '_DebuggerTrapWithState':
                event['panic_strings'] = {}
                for register, key in (('x1', 'message'), ('x2', 'format')):
                    address = registers[register]
                    event['panic_strings'][key] = entry.bounded_memory_read(remote, address, 1024,
                        (address, address + 1024), c_string=True, nullable=True)
                cell = bounded(remote, registers['x3'], 8, 'actual panic va_list cursor cell')
                event['va_list_cell'] = cell
                if cell['status'] == 'complete':
                    address = int.from_bytes(bytes.fromhex(cell['data_hex']), 'little')
                    slots = bounded(remote, address, 256, 'actual panic va_list fixed slots')
                    event['va_list_slots'] = slots
                    if (slots['status'] == 'complete' and
                        event['panic_strings']['format'].get('text_utf8', '').startswith('%s at pc 0x%016llx')):
                        saved = int.from_bytes(bytes.fromhex(slots['data_hex'])[24:32], 'little')
                        event['saved_state'] = bounded(remote, saved, 384, 'actual panic saved-state pointer')
            (output / 'progress.json').write_text(json.dumps(result, indent=2) + '\n')
            if name in ('timed-interrupt', 'unexpected-stop', '_DebuggerTrapWithState'):
                event.update(stack_capture(remote, registers))
                break
            assert remote.request(f'z1,{pc:x},4') == 'OK'
            installed.remove(pc)
            del watches[pc]
            paused = False
            step = remote.request('s')
            paused = step.startswith(('T05', 'S05'))
            assert paused, step
            if name in ('_unix_syscall', '_arm_prepare_syscall_return', '_vfs_fsadd') and visits[name] < 12:
                add_watch(sym(name), name)
            if pending_returns.get(pc):
                add_watch(pc, '_function_return')
            elif user_returns.get(pc):
                add_watch(pc, '_owned_syscall_return')
        result['status'] = 'actual-checkpoints-and-stopped-registers-captured'
    except Exception as error:
        result.update(status='partial', error=repr(error))
    finally:
        if paused and time.monotonic() < remote.deadline:
            for address in sorted(installed):
                assert remote.request(f'z1,{address:x},4') == 'OK'
        result['x18_gate_pending'] = gate_watch.pending
        result['foreign_x18_gate_stops'] = gate_watch.foreign
        result['pacga']['pending_pre'] = pacga_pending
        result['observer_unchanged'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == result['observer_sha256']
        result['owned_init_input_unchanged'] = hashlib.sha256(init_path.read_bytes()).hexdigest() == \
            INIT_SHA256
        result['pinned_inputs_unchanged'] = all(hashlib.sha256(Path(row['path']).read_bytes()).hexdigest()
            == row['sha256'] for row in input_identities.values())
        result['unreturned_observed_calls'] = [dict(return_pc=hex(address), name=context['name'],
            entry_sp=hex(context['sp'])) for address, contexts in pending_returns.items() for context in contexts]
        result['unobserved_user_returns'] = [dict(return_pc=hex(address), number=context['number'],
            entry_event_index=context['inputs']['entry_event_index'], special_return=context['special_return'])
            for address, contexts in user_returns.items() for context in contexts]
        record['progress'] = result
        (output / 'progress.json').write_text(json.dumps(result, indent=2) + '\n')
        record['status'] = 'diagnostic-stop'


entry.observe_debugger = observe
original_run = entry.run


def instruction_clock_run(args, **options):
    assert args.clock_mode == CLOCK_MODE
    return original_run(args, **options)


entry.run = instruction_clock_run
raise SystemExit(adapter.main())
