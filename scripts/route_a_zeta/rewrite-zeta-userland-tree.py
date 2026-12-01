#!/usr/bin/env python3
"""Rewrite every thin arm64e userland Mach-O of a mounted root volume.

launchd runs boot tasks and daemons that are separate images (/sbin/mount,
keybagd, ...), and XNU refuses each of them as arm64e. This walks a
read-only mount of the volume, picks every regular file whose header is a
thin arm64e execute, dylib, dylinker or bundle image, and rewrites it with
rewrite-zeta-userland (same code proof, PAC lowering and re-signing), in
parallel. Hard links are rewritten once. Each output keeps its original path
under --output. The report lists, per image, every path with the owner, group
and mode to restore, the input and output SHA-256 and the trust cache entry
of its new cdhash; --file-list writes the matching write-zeta-apfs-files
input. Images the rewrite refuses are reported with the reason and left out,
and the exit status is then 1.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import struct
import sys

spec = importlib.util.spec_from_file_location('zeta_userland_rewriter', Path(__file__).with_name('rewrite-zeta-userland.py'))
rewriter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rewriter)
pacga = rewriter.pacga
from arm64_lowering import tree_checkpoint as checkpoint

STATE = {}


def candidates(root):
    """{(device, inode): [paths]} of thin arm64e images of a supported file type, paths relative to root."""
    found = {}

    def failed_walk(error):
        # An unread directory could contain the other half of a live monitor
        # / new SVC pair. A partial discovery is not a complete supplied domain.
        raise error

    for directory, _, names in os.walk(root, onerror=failed_walk):
        for name in names:
            path = os.path.join(directory, name)
            status = os.lstat(path)
            if not os.path.stat.S_ISREG(status.st_mode) or status.st_size < 32:
                continue
            with open(path, 'rb') as stream:
                head = stream.read(16)
            rewriter.require(len(head) == 16, 'candidate changed or was truncated during discovery')
            magic, cputype, subtype, filetype = struct.unpack('<4I', head)
            if (magic == 0xfeedfacf and cputype == rewriter.CPU_TYPE_ARM64 and
                    subtype & ~rewriter.CPU_SUBTYPE_MASK == rewriter.CPU_SUBTYPE_ARM64E and
                    filetype in rewriter.FILETYPES):
                found.setdefault((status.st_dev, status.st_ino), []).append('/' + os.path.relpath(path, root))
    return {key: sorted(paths) for key, paths in found.items()}


def rewrite_one(paths):
    root, output = STATE['root'], STATE['output']
    try:
        original, source = checkpoint.source_snapshot(root, paths)
        binding = STATE.get('checkpoint_binding')
        resumed = checkpoint.restore(STATE.get('resume_from'), binding, paths, source,
                                     original, rewriter, STATE['entries'])
        if resumed is not None:
            data, image = resumed
        else:
            data, report = rewriter.rewrite(original, platform_identifier=STATE.get('platform_identifier'),
                                            hardened_runtime=STATE.get('hardened_runtime'),
                                            pacga_policy=STATE.get('pacga_policy', 'reject'),
                                            pacga_kernel=STATE.get('pacga_kernel'))
            rewriter.require(report['pacga_runtime'] == STATE.get('pacga_runtime'),
                             'PACGA runtime changed after tree admission')
            attributes = STATE['entries'].get(bytes.fromhex(report['original_cdhash']))
            rewriter.require(attributes is not None, 'the original image is not in the supplied Apple trust caches')
            image = dict(paths=paths, output=paths[0], uid=source['uid'], gid=source['gid'],
                         mode=source['mode'], filetype=report['filetype'], identifier=report['identifier'],
                         instruction_edits=report['instruction_edits'], instruction_counts=report['instruction_counts'],
                         edits_by_evidence=report['code_proof']['edits_by_evidence'], kept=report['code_proof']['kept'],
                         original_cdhash=report['original_cdhash'], cdhash=report['cdhash'],
                         input_sha256=source['sha256'], output_sha256=hashlib.sha256(data).hexdigest(),
                         pacga_policy=report['pacga_policy'], pacga_runtime=report['pacga_runtime'],
                         exclusive_edit_admission=report['code_proof']['exclusive_edit_admission'],
                         retained_isa_requirements=report['retained_isa_requirements'],
                         os_boot_verified=False, target_isa_audited=False, hardware_tested=False,
                         checkpoint_reused=False,
                         trust_cache_entry=dict(cdhash=report['cdhash'], hash_type=attributes[0], flags=attributes[1],
                                                constraint_category=attributes[2], copied_from_original=True))
        target = checkpoint.rooted(output, paths[0])
        target.parent.mkdir(parents=True, exist_ok=True)
        checkpoint.atomic_bytes(target, data)
        if binding is not None:
            checkpoint.save(output, binding, paths, source, image)
        return image
    except (OSError, ValueError, struct.error, KeyError, IndexError, TypeError) as error:
        return dict(paths=paths, error=f'{type(error).__name__}: {error}')


def initialize(state):
    STATE.clear()
    STATE.update(state)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--root', required=True, type=Path, help='read-only mount of the volume')
    parser.add_argument('--output', required=True, type=Path, help='new directory for the rewritten images')
    parser.add_argument('--apple-trust-cache', required=True, action='append', type=Path,
                        help='IM4P trust cache that lists the original images (repeatable)')
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--file-list', type=Path, help='write-zeta-apfs-files --file-list for every path')
    parser.add_argument('--jobs', type=int, default=os.cpu_count() or 1)
    parser.add_argument('--resume-from', type=Path,
                        help='reuse verified per-image checkpoints from a previous output; --output stays new')
    parser.add_argument('--pacga-policy', choices=pacga.POLICIES, default='reject')
    parser.add_argument('--pacga-kernel', type=Path, help='matching linked kernel for the explicit PACGA ABI')
    parser.add_argument('--platform-identifier', type=int, help='explicit CodeDirectory platform byte override')
    parser.add_argument('--hardened-runtime', action=argparse.BooleanOptionalAction, default=None)
    args = parser.parse_args(argv)
    destinations = [args.output, args.report] + ([args.file_list] if args.file_list else [])
    rewriter.require(len({path.resolve() for path in destinations}) == len(destinations),
                     'output, report and file list must be distinct')
    rewriter.require(all(not path.exists() and not path.is_symlink() for path in destinations),
                     'refusing to overwrite output, report or file list')
    rewriter.require(args.jobs > 0, 'jobs must be positive')
    rewriter.require(args.root.is_dir() and not args.root.is_symlink(), 'root must be a real directory')
    root = args.root.resolve()
    rewriter.require(not args.output.resolve().is_relative_to(root), 'output must be outside input root')
    runtime = pacga.runtime_binding(args.pacga_policy, args.pacga_kernel)
    entries, trust_inputs = {}, []
    for path in args.apple_trust_cache:
        container, _ = checkpoint.read_stable(path)
        kind, raw = rewriter.im4p_payload(container)
        rewriter.require(kind in ('trst', 'trcs'), 'unsupported trust-cache IM4P type')
        entries.update(rewriter.trust_cache_entries(raw))
        trust_inputs.append(dict(bytes=len(container), sha256=hashlib.sha256(container).hexdigest(), kind=kind))
    options = dict(trust_inputs=trust_inputs, platform_identifier=args.platform_identifier,
                   hardened_runtime=args.hardened_runtime, pacga_policy=args.pacga_policy,
                   pacga_kernel=args.pacga_kernel)
    binding = checkpoint.make_binding(**options)
    previous = checkpoint.validate_resume(args.resume_from, binding)
    groups = sorted(candidates(args.root).values())
    for group in groups:
        for path in group:
            checkpoint.relative_path(path)
    args.output.mkdir(parents=True)
    checkpoint.start(args.output, binding)
    state = dict(root=args.root, output=args.output.resolve(), entries=entries,
                 platform_identifier=args.platform_identifier, hardened_runtime=args.hardened_runtime,
                 pacga_policy=args.pacga_policy, pacga_kernel=args.pacga_kernel, pacga_runtime=runtime,
                 checkpoint_binding=binding, resume_from=previous)
    with multiprocessing.Pool(args.jobs, initialize, (state,)) as pool:
        results = list(pool.imap_unordered(rewrite_one, groups, chunksize=2))
    rewriter.require(pacga.runtime_binding(args.pacga_policy, args.pacga_kernel) == runtime,
                     'PACGA runtime changed during tree rewrite')
    rewriter.require(checkpoint.make_binding(**options) == binding,
                     'conversion rules or decoders changed during tree rewrite')
    current_trust = []
    for path in args.apple_trust_cache:
        container, _ = checkpoint.read_stable(path)
        kind, _ = rewriter.im4p_payload(container)
        current_trust.append(dict(bytes=len(container), sha256=hashlib.sha256(container).hexdigest(), kind=kind))
    rewriter.require(current_trust == trust_inputs, 'trust inputs changed during tree rewrite')
    results.sort(key=lambda result: result['paths'][0])
    images = [result for result in results if 'error' not in result]
    failures = [result for result in results if 'error' in result]
    domain = pacga.exclusive_domain_admission(
        ((image['paths'][0], image['exclusive_edit_admission']) for image in images),
        selected=args.pacga_policy)
    if not domain['admitted']:
        failures.append(dict(paths=['<conversion-domain>'],
                             error='unsupported exclusive-state escape across rewritten owners'))
    report = dict(schema='zeta-userland-tree-rewrite-v1', root=str(args.root.resolve()),
                  output=str(args.output.resolve()), images=images, failures=failures,
                  pacga_policy=args.pacga_policy, pacga_runtime=runtime,
                  exclusive_domain_admission=domain,
                  discovery_scope='supported-thin-arm64e-filetypes-under-supplied-root',
                  omitted_external_owners_qualified=False,
                  whole_process_qualified=False,
                  complete=not failures,
                  totals=dict(images=len(images), paths=sum(len(i['paths']) for i in images), failures=len(failures),
                              instruction_edits=sum(i['instruction_edits'] for i in images),
                              filetypes=dict(Counter(i['filetype'] for i in images)),
                              edits_by_evidence=dict(sum((Counter(i['edits_by_evidence']) for i in images), Counter()))),
                  hardware_tested=False, os_boot_verified=False, target_isa_audited=False,
                  checkpoints=dict(schema=checkpoint.SCHEMA, directory=checkpoint.DIRECTORY,
                                   resume_from=str(previous) if previous else None,
                                   rules_sha256=checkpoint.digest(checkpoint.canonical(binding)),
                                   reused_images=sum(bool(i['checkpoint_reused']) for i in images),
                                   analyzed_images=sum(not i['checkpoint_reused'] for i in images)))
    with args.report.open('x') as stream:
        json.dump(report, stream, indent=1)
        stream.write('\n')
    if args.file_list and not failures:
        listing = [dict(source=str(args.output.resolve() / image['output'].lstrip('/')), path=path,
                        uid=image['uid'], gid=image['gid'], mode=image['mode'])
                   for image in images for path in image['paths']]
        with args.file_list.open('x') as stream:
            json.dump(listing, stream, indent=1)
            stream.write('\n')
    print(json.dumps(report['totals']))
    for failure in failures[:10]:
        print(f'rewrite-zeta-userland-tree: {failure["paths"][0]}: {failure["error"]}', file=sys.stderr)
    return 1 if failures else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f'rewrite-zeta-userland-tree: {error}', file=sys.stderr)
        sys.exit(2)
