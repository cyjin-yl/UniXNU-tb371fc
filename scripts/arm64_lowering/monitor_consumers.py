"""Conservative consumer-entry proof for the explicit PACGA process ABI.

This does not turn symbols, function starts or positive pointer metadata into
a complete set of computed destinations. It proves independence from an
incoming exclusive monitor for the supplied, already-proven instruction graph
and separately records the exact unresolved control-flow frontier. In
particular, a normal RET is not assumed to clear the monitor or to return to
an invented caller. No result here overrides the existing PACGA window gate.
"""
from __future__ import annotations

from collections import Counter, deque
import hashlib
import json
import re


LOADS = frozenset(('ldxr', 'ldxrb', 'ldxrh', 'ldaxr', 'ldaxrb', 'ldaxrh', 'ldxp', 'ldaxp'))
STORES = frozenset(('stxr', 'stxrb', 'stxrh', 'stlxr', 'stlxrb', 'stlxrh', 'stxp', 'stlxp'))
CONSUMERS = STORES | {'wfe', 'wfet'}
CALLS = frozenset(('bl', 'blr', 'blraa', 'blraaz', 'blrab', 'blrabz'))
INDIRECT = frozenset(('br', 'braa', 'braaz', 'brab', 'brabz'))
RETURNS = frozenset(('ret', 'retab', 'retaa', 'eret', 'eretaa', 'eretab'))
EXCEPTIONS = frozenset(('svc', 'hvc', 'smc', 'brk', 'udf', 'hlt'))
TERMINALS = frozenset(('brk', 'udf', 'hlt'))
CONDITIONAL = frozenset(('cbz', 'cbnz', 'tbz', 'tbnz'))
TARGET = re.compile(r'#(-?0x[0-9a-fA-F]+|-?[0-9]+)$')

# Event-register origin is separate from monitor origin. A first WFE after
# SEVL can consume its definite local event even if a monitor was inherited.
# A second WFE must not inherit that conclusion after the event was consumed.
EVENT_INCOMING, EVENT_SET, EVENT_CLEAR = range(3)


def _target(operands):
    match = TARGET.search(operands.strip())
    return int(match.group(1), 0) if match else None


def analyze(insns, proven, tables, entries, *, known_data=(), example_limit=12):
    """Return local dominance and complete-entry status as different facts.

`entries` are conservative *deny* roots, not new code evidence. A call return
is another unknown incoming state until an actual callee summary is proved.
Each load-exclusive establishes a fresh local origin; the caller must still
run the original PACGA-live-window check from that new load independently.

Unresolved indirect calls/branches, returns, cross-owner edges, unexplained
instruction words and unvisited consumers keep complete_entry_closure false.
There is deliberately no option to assert that those destinations are closed.
"""
    if not 1 <= example_limit <= 64:
        raise ValueError('monitor consumer example bound must be 1..64')
    data_words = set(known_data)
    jumps = {}
    for table in tables:
        pc = table['dispatch']
        if pc in jumps or pc not in proven or insns[pc][0] not in INDIRECT:
            raise ValueError('monitor proof has a duplicate or non-code table dispatch')
        targets = tuple(table['targets'])
        if not targets or any(t not in proven for t in targets):
            raise ValueError('monitor table target leaves proven code')
        jumps[pc] = targets
    frontiers = set()
    roots = set()
    consumers = {}

    def frontier(pc, kind, target=None):
        frontiers.add((pc, kind, target))

    def edge(source, destination):
        if destination is None:
            frontier(source, 'unparsed-direct-destination')
        elif destination not in proven:
            frontier(source, 'destination-outside-proven-owner', destination)
        return destination

    def successors(pc):
        mnemonic, operands = insns[pc]
        if mnemonic in RETURNS or mnemonic in TERMINALS:
            return ()
        if mnemonic in INDIRECT:
            return jumps.get(pc, ())
        if mnemonic == 'b':
            return (_target(operands),)
        if mnemonic.startswith(('b.', 'bc.')) or mnemonic in CONDITIONAL:
            return (_target(operands), pc + 4)
        return (pc + 4,)

    for pc in entries:
        if pc in proven:
            roots.add(pc)
        else:
            frontier(pc, 'declared-entry-not-proven-code')
    for pc, (mnemonic, operands) in insns.items():
        if pc not in proven:
            if pc not in data_words:
                frontier(pc, 'instruction-word-neither-proven-code-nor-known-data')
            continue
        if pc & 3:
            raise ValueError('unaligned proven instruction')
        if mnemonic in CONSUMERS:
            consumers[pc] = {'mnemonic': mnemonic, 'incoming_states': set(), 'unsafe_states': set()}
        if mnemonic in RETURNS:
            frontier(pc, 'return-destination-provenance-unresolved')
        elif mnemonic in ('tstart', 'tcommit', 'tcancel', 'ttest'):
            frontier(pc, 'transaction-control-flow-unmodeled')
        elif mnemonic in EXCEPTIONS:
            frontier(pc, 'exception-resume-entry-domain-unresolved')
        elif mnemonic in INDIRECT and pc not in jumps:
            frontier(pc, 'computed-branch-destination-unresolved')
        elif mnemonic in CALLS:
            # A complete BL target is useful evidence, but never a summary of
            # the monitor/event state on its actual return continuation.
            if mnemonic == 'bl':
                destination = edge(pc, _target(operands))
                if destination in proven:
                    roots.add(destination)
            else:
                frontier(pc, 'computed-call-destination-unresolved')
            if pc + 4 in proven:
                roots.add(pc + 4)
        for target in successors(pc):
            edge(pc, target)

    work = deque((pc, True, EVENT_INCOMING) for pc in roots)
    visited = {}
    states = 0
    while work:
        pc, inherited, event = work.pop()
        if pc not in proven:
            continue
        # Six possible abstract states per aligned instruction, page packed.
        state = int(inherited) * 3 + event
        page, bit = pc >> 12, 1 << (((pc & 0xfff) >> 2) * 6 + state)
        seen = visited.get(page, 0)
        if seen & bit:
            continue
        visited[page] = seen | bit
        states += 1
        mnemonic, operands = insns[pc]
        if pc in consumers:
            consumers[pc]['incoming_states'].add((inherited, event))
            unsafe = inherited if mnemonic in STORES else (
                mnemonic == 'wfet' or (event != EVENT_SET and (inherited or event == EVENT_INCOMING)))
            if unsafe:
                consumers[pc]['unsafe_states'].add((inherited, event))
        if mnemonic in LOADS or mnemonic in STORES or mnemonic == 'clrex' or mnemonic in EXCEPTIONS:
            inherited = False
        if mnemonic == 'sevl':
            event = EVENT_SET
        elif mnemonic == 'wfe':
            event = EVENT_CLEAR
        if mnemonic in CALLS:
            inherited, event = True, EVENT_INCOMING
        work.extend((target, inherited, event) for target in successors(pc) if target in proven)

    records = []
    local = True
    for pc, value in sorted(consumers.items()):
        reached = bool(value['incoming_states'])
        independent = reached and not value['unsafe_states']
        local &= independent
        if not reached:
            frontier(pc, 'consumer-not-reached-from-conservative-entries')
        records.append({'va': hex(pc), 'mnemonic': value['mnemonic'],
                        'incoming_states': sorted(value['incoming_states']),
                        'unsafe_states': sorted(value['unsafe_states']),
                        'independent_for_declared_graph': independent})
    ordered = sorted(frontiers, key=lambda x: (x[0], x[1], -1 if x[2] is None else x[2]))
    encoded = [dict(va=hex(pc), reason=kind, **({'target': hex(target)} if target is not None else {}))
               for pc, kind, target in ordered]
    rows = json.dumps(encoded, sort_keys=True, separators=(',', ':')).encode()
    by_kind = {}
    for value in encoded:
        examples = by_kind.setdefault(value['reason'], [])
        if len(examples) < min(example_limit, 4):
            examples.append(value)
    return {
        'schema': 'route-a-monitor-consumer-entry-v1',
        'consumer_count': len(records), 'consumers': records,
        'local_consumer_independence': local,
        'complete_entry_closure': not ordered and bool(roots),
        'eligible_to_discharge_live_escapes': local and not ordered and bool(roots),
        'admission_granted': False,
        'conservative_entry_count': len(roots), 'abstract_states_visited': states,
        'frontier_count': len(encoded), 'frontier_counts': dict(Counter(x[1] for x in ordered)),
        'frontier_examples': encoded[:example_limit],
        'frontier_examples_by_kind': by_kind,
        'frontier_sha256': hashlib.sha256(rows).hexdigest(),
        'limits': [
            'Positive declarations and address references do not close computed mid-function entries.',
            'A load-exclusive replaces only the incoming origin; the original PACGA window check remains required.',
            'Return targets and unknown calls remain unresolved; no AAPCS or function-name exemption is applied.',
            'WFET has no event-state model and is rejected when reached.',
            'This result does not by itself admit a rewrite or establish complete process input closure.',
        ],
    }
