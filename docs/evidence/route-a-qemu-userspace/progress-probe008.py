"""Owned diagnostic: defer user-memory identity checks until an actual EL0 stop."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import struct
import sys
import threading
import time

W = Path('/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00')
sys.path.insert(0, str(W / 'repo/scripts'))
import probe_route_a_qemu_entry as entry
import probe_route_a_fileset_entry as adapter
from route_a_fileset_image import header, member, function_starts

INIT_SHA256 = '766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b'


def load_input_pins(argv):
    """Require owner-fixed new collection/native pins before the adapter can run."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--observer-input-pins', type=Path, required=True)
    options, remaining = parser.parse_known_args(argv)
    pin_path = options.observer_input_pins.resolve(strict=True)
    pin_bytes = pin_path.read_bytes()
    pins = json.loads(pin_bytes)
    if pins.get('schema') != 'route-a-progress-probe008-pins-v1':
        raise ValueError('observer008 requires its explicit input-pin schema')
    blobs, identities = {}, {}
    for role in ('kernel', 'native', 'owned_init'):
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
        raise ValueError('observer008 is scoped to the unchanged owned init')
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
sys.argv[1:] = remaining_args
kernel = Path(input_identities['kernel']['path'])
raw = input_blobs['kernel']
init_path = Path(input_identities['owned_init']['path'])
init_raw = input_blobs['owned_init']
init_code = init_raw[0x4000:0x41d8]
if len(init_code) != 472:
    raise ValueError('owned init code extent changed')
# Relative return sites from the pinned owned program, never fixed PIE addresses.
INIT_RETURN_OFFSETS = {5: (0x2c,), 20: (0x4c, 0xb8), 4: (0x160,), 93: (0xac, 0x13c)}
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


def return_matches(context, registers):
    return context['sp'] == registers['sp'] and all(
        context['callee_saved'][key] == registers[key] for key in CALLEE_SAVED)


def bounded(remote, address, size, reason):
    assert size <= 1024 and 0 < address < address + size < 1 << 64
    result = entry.bounded_memory_read(remote, address, size, (address, address + size))
    result['scope'] = reason
    return result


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
PLATFORM_GLOBALS = tuple(('_armdt_platform_' + name, 4) for name in (
    'configured', 'child_count', 'cpu_count', 'bus_count', 'defaults_count', 'nvram_proxy', 'device_count'))


def platform_state(remote):
    result = {'globals': {}}
    for name, width in RTC_GLOBALS + GIC_GLOBALS + PLATFORM_GLOBALS:
        item = bounded(remote, sym(name), width, 'actual linked platform global ' + name)
        result['globals'][name] = item
        if item['status'] == 'complete':
            data = bytes.fromhex(item['data_hex'])
            item['u32_values'] = list(struct.unpack('<' + 'I' * (width // 4), data))
            if width == 8:
                item['u64_value'] = int.from_bytes(data, 'little')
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
    evidence['code'] = bounded(remote, base, len(init_code),
        'all 472 pinned owned-init code bytes at the actual EL0 PIE address')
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
             '_IOFindBSDRoot', '_mdevadd', '_mdevlookup', '_VFS_MOUNT',
             '__ZN13ArmDTPlatform9configureEP9IOService', '__ZN6ArmCpu5startEP9IOService')
    watches = {sym(name): name for name in names}
    watches[APFS_MOUNTROOT] = '_retained_apfs_mountroot'
    watches[int(target['va'], 16)] = '_DebuggerTrapWithState'
    output = Path(sys.argv[sys.argv.index('--output') + 1])
    result = dict(events=[], diagnostic_only=True, guest_bytes_modified=False,
                  clock_mode='instruction-1ns', full_apple_userspace_claimed=False,
                  owned_init_el0_observed=False, owned_pid1_syscall_verified=False,
                  console_open_verified=False,
                  input_identities=input_identities,
                  observer_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    installed = set()
    paused = True
    pending_returns = {}
    known_code_base = None
    user_returns = {}
    syscall_inputs = {}
    visits = {}
    record.update(verified=False, status='progress-observing')

    def add_watch(address, name):
        assert address not in watches, (hex(address), name)
        assert remote.request(f'Z1,{address:x},4') == 'OK'
        watches[address] = name
        installed.add(address)

    try:
        for address in watches:
            assert remote.request(f'Z1,{address:x},4') == 'OK'
            installed.add(address)
        for _ in range(128):
            paused = False
            stopped = remote.request('c')
            paused = stopped.startswith(('T05', 'S05', 'T02', 'S02'))
            assert paused, stopped
            registers = remote.core_registers({})
            pc = registers['pc']
            name = watches.get(pc, 'timed-interrupt' if stopped.startswith(('T02', 'S02')) else 'unexpected-stop')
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
            if name == '_IOFindBSDRoot.return':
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
                    if address in watches:
                        assert watches[address] == '_owned_syscall_return', 'user return watch conflict'
                    else:
                        add_watch(address, '_owned_syscall_return')
            if name == '_owned_syscall_return':
                context = user_return_context
                event['syscall_context'] = context
                event['user_return_context_verified'] = True
                evidence = event['owned_init_el0_verification'] = verify_user_return(remote, registers, context)
                if evidence['verified']:
                    known_code_base = int(evidence['code_base'], 16)
                    result['owned_init_el0_observed'] = True
                    if (context['number'] == 20 and context['error'] == 0 and
                        evidence.get('ordinary_return_verified') and registers['x0'] == 1):
                        result['owned_pid1_syscall_verified'] = True
                    if evidence.get('console_open_verified'):
                        result['console_open_verified'] = True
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


def instruction_clock_run(args):
    args.clock_mode = 'instruction-1ns'
    return original_run(args)


entry.run = instruction_clock_run
raise SystemExit(adapter.main())
