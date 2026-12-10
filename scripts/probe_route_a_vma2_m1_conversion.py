#!/usr/bin/env python3
"""Run the fileset's provider conversion proof on the M1 closure of macOS
27.3's VirtualMac2,1 kernelcache, before any native relink exists.

build_route_a_fileset.emit converts every selected kext to the plain-pointer
ABI with route_a_fileset_providers.conversion_edits before it touches the
native kernel. That step needs only the original collection and the pinned,
patched XnuPrelink (for dependency_closure and inline_data_ranges). This
script runs exactly that step, the same calls emit makes, and fails if one of
the claims below does not hold. Nothing is executed and no Apple bytes are
written: the output is bundle identifiers and counts.

The claims (see docs/ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md, M1):
  1. The stage 4 roots (the non-KPI members of the recorded stage 4 closure,
     docs/evidence/route-a-macos27-stage4-apple-dyld-launchd-20261208.json)
     give the recorded closure on both mac17j and vma2. The conversion is
     complete on both, and the two proofs agree: the same proven and
     rewritten instructions, per kext and per instruction kind, and the same
     tables. So vma2 changes nothing for the members the earlier stages boot.
     Not compared: by_proof_grade, which only records whether an instruction
     was first reached from a pointer root or a linker-declared start.
  2. Adding AppleARMGIC and AppleVirtualPlatform gives, on vma2, exactly the
     stage 4 closure joined with the recorded dependency closure of those two
     roots (route-a-macos27-vma2-pcie-msi-20261210.json). The conversion of
     that whole closure is complete: no rejected rewrite candidate, no
     unsupported instruction, no outgoing kernel edge left unbound.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import resource
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_route_a_fileset as fileset  # noqa: E402
from route_a_fileset_providers import conversion_edits  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
STAGE4 = REPO / 'docs/evidence/route-a-macos27-stage4-apple-dyld-launchd-20261208.json'
PCIE = REPO / 'docs/evidence/route-a-macos27-vma2-pcie-msi-20261210.json'
MAC17J_SHA256 = 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9'
VMA2_SHA256 = 'afaf59fa53f9345e092511e5e9f07b7a6c53a17ca29c596525f3837d9baa52a8'
M1_ROOTS = ('com.apple.driver.AppleARMGIC', 'com.apple.driver.AppleVirtualPlatform')
AGREE = ('proven_instructions', 'rewritten_instructions', 'linker_starts', 'instruction_bytes',
         'by_instruction', 'by_owner', 'tables', 'table_data_words', 'known_pool_words')


def fail(message):
    raise SystemExit('probe failed: ' + message)


def plain(value):
    """The proof report holds numpy integers; make it JSON."""
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [plain(v) for v in value]
    if hasattr(value, 'item'):
        return value.item()
    return value


def load(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        fail(f'{path.name} is not the pinned 26C5035r input')
    return data


def convert(modules, raw, roots):
    """The two calls build_route_a_fileset.emit makes before the native."""
    base = modules['fileset_emit']
    closure = base.dependency_closure(modules['kc_image'].Image(raw), list(roots))
    started = time.time()
    _, proof = conversion_edits(raw, closure, base.inline_data_ranges)
    proof = plain(proof)
    if not proof['conversion_complete'] or proof['rejected_candidates'] or \
            proof['unsupported_instructions'] or proof['outgoing_kernel_edges']:
        fail('conversion is not complete for roots ' + ', '.join(roots))
    if proof['authentication_preserved'] or not proof['plain_pointer_abi']:
        fail('the proof did not target the plain-pointer ABI')
    return set(closure), proof, round(time.time() - started, 1)


def summary(closure, proof, seconds):
    rejected = Counter(r['grade'] for r in proof['roots']['rejected'])
    return {
        'closure': sorted(closure),
        'members_converted': len(proof['members']),
        **{key: proof[key] for key in AGREE if key not in ('by_owner',)},
        'by_proof_grade': proof['by_proof_grade'],
        'rejected_candidates': len(proof['rejected_candidates']),
        'unsupported_instructions': len(proof['unsupported_instructions']),
        'outgoing_kernel_edges': len(proof['outgoing_kernel_edges']),
        'tentative_roots': {
            'pointer_accepted': proof['roots']['pointer_accepted'],
            'start_accepted': proof['roots']['start_accepted'],
            'stub_accepted': proof['roots'].get('stub_accepted', 0),
            'gap_accepted': proof['roots'].get('gap_accepted', 0),
            'not_code_by_grade': dict(sorted(rejected.items())),
        },
        'conversion_complete': proof['conversion_complete'],
        'seconds': seconds,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('mac17j', type=Path, help='decompressed kernelcache.release.mac17j')
    ap.add_argument('vma2', type=Path, help='decompressed kernelcache.release.vma2')
    ap.add_argument('--xnuprelink', type=Path, required=True,
                    help='XnuPrelink at the pinned commit with the repository patches applied')
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--meta', default='{}', help='JSON object merged in as provenance')
    args = ap.parse_args()

    modules = fileset.load_upstream(args.xnuprelink)
    recorded = json.loads(STAGE4.read_text())['t0sz25_stage4_kernel']['closure']
    stage4_roots = tuple(r for r in recorded if not r.startswith('com.apple.kpi.'))
    pcie_closure = set(json.loads(PCIE.read_text())['dependency_closure'])

    stage4, raws = {}, {}
    for name, path, sha in (('mac17j', args.mac17j, MAC17J_SHA256), ('vma2', args.vma2, VMA2_SHA256)):
        raws[name] = load(path, sha)
        stage4[name] = convert(modules, raws[name], stage4_roots)
        if stage4[name][0] != set(recorded):
            fail(f'{name}: the stage 4 roots do not give the recorded stage 4 closure')
    a, b = stage4['mac17j'][1], stage4['vma2'][1]
    differ = [key for key in AGREE if a[key] != b[key]]
    if differ:
        fail('the stage 4 proofs differ between mac17j and vma2 in ' + ', '.join(differ))

    closure, proof, seconds = convert(modules, raws['vma2'], stage4_roots + M1_ROOTS)
    if closure != set(recorded) | pcie_closure:
        fail('the M1 closure is not the stage 4 closure joined with the PCIe/MSI closure')
    added = sorted(closure - set(recorded))

    out = json.loads(args.meta)
    out.update({
        'schema': 'route-a-macos27-vma2-m1-conversion-evidence-v1',
        'probe': 'scripts/probe_route_a_vma2_m1_conversion.py',
        'inputs': {
            'mac17j': {'name': 'kernelcache.release.mac17j (decompressed)', 'sha256': MAC17J_SHA256},
            'vma2': {'name': 'kernelcache.release.vma2 (decompressed)', 'sha256': VMA2_SHA256},
            'xnuprelink': {'commit': fileset.UPSTREAM_REVISION, 'pinned_sources': fileset.PINS},
            'stage4_closure_from': str(STAGE4.relative_to(REPO)),
            'pcie_closure_from': str(PCIE.relative_to(REPO)),
        },
        'decoder': {'version': a['decoder']['version'].splitlines()[0],
                    'sha256': a['decoder']['binary']['sha256']},
        '1_stage4_roots': list(stage4_roots),
        '1_stage4_mac17j': summary(*stage4['mac17j']),
        '1_stage4_vma2': summary(*stage4['vma2']),
        '1_stage4_proofs_agree_on': list(AGREE),
        '2_m1_roots': list(stage4_roots + M1_ROOTS),
        '2_m1_vma2': summary(closure, proof, seconds),
        '2_m1_added_members': {m: proof['by_owner'].get(m, 0) for m in added},
        'peak_rss_mib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024,
        'not_shown': ['the native relink and the vma2 IOStorageFamily contract digest',
                      'kernel-side name mapping of the added members (needs the native)',
                      'that any added kext starts in a guest'],
        'conclusion': ('Every kext the M1 lane adds on vma2, and every kext the earlier '
                       'stages boot, passes the existing plain-pointer conversion proof. '
                       'On the stage 4 members vma2 and mac17j give the same proof, so '
                       'switching the QEMU lane to vma2 changes nothing there. What remains '
                       'for an M1 fileset is the native side: the relinked kernel, its name '
                       'map, and the vma2 IOStorageFamily contract.'),
    })
    args.output.write_text(json.dumps(out, indent=1) + '\n')
    print(json.dumps({'stage4_rewritten': a['rewritten_instructions'],
                      'm1_members': len(closure), 'm1_rewritten': proof['rewritten_instructions'],
                      'added': len(added)}, indent=1))


if __name__ == '__main__':
    main()
