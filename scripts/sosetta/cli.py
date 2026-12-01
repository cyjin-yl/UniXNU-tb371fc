"""Command line for Sosetta: targets, audit, translate and verify.

Outputs are research artifacts for a matching kernel and loader, never a
deployable system image. Nothing is downloaded and no existing file is replaced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from arm64_lowering.macho import MachOError, UnsupportedMachO

from . import cache as cache_audit
from . import target as targets
from . import translate

ARM64, ARM64E = 0x0100000C, 2


def thin_arm64e(data: bytes) -> tuple[bytes, dict | None]:
    """The arm64e slice of a universal file, or the input when it is already thin.

    Only the classic big-endian fat headers are read. Selecting a slice is an
    audit convenience; a slice is not a complete, separately signed input.
    """
    if len(data) < 8 or struct.unpack_from(">I", data)[0] not in (0xCAFEBABE, 0xCAFEBABF):
        return data, None
    wide = struct.unpack_from(">I", data)[0] == 0xCAFEBABF
    count = struct.unpack_from(">I", data, 4)[0]
    size = 32 if wide else 20
    if not 0 < count <= 64 or 8 + count * size > len(data):
        raise MachOError("malformed universal header")
    found = []
    for index in range(count):
        cpu, subtype, offset, length = struct.unpack_from(">2I2Q" if wide else ">4I", data, 8 + index * size)
        if cpu == ARM64 and subtype & 0x00FFFFFF == ARM64E:
            if offset + length > len(data) or offset % 4:
                raise MachOError("universal slice leaves the file")
            found.append((offset, length, subtype))
    if len(found) != 1:
        raise MachOError("universal file does not hold exactly one arm64e slice")
    offset, length, subtype = found[0]
    return data[offset:offset + length], dict(offset=offset, bytes=length, cpu_subtype=hex(subtype),
                                              container_sha256=hashlib.sha256(data).hexdigest())


def _dump(report, path):
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if path is None:
        sys.stdout.write(text)
    else:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(text)


def _summary(section):
    return dict(target=section["target"]["name"], proven=section["proof"]["proven_instructions"],
                lowered=section["lowered"]["by_rule"],
                retained={group["feature"]: group["sites"] for group in section["retained"]},
                native_on_target=section["native_on_target"])


def main(argv=None):
    import route_a
    from arm64_lowering.pacga import POLICIES

    parser = argparse.ArgumentParser(prog="sosetta", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("targets", help="show the validated target descriptions")
    for name in ("audit", "translate", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--target", required=True)
        command.add_argument("--pacga-policy", choices=POLICIES, default="reject")
        command.add_argument("--share-helpers", action="store_true",
                             help="deduplicate repeated long islands via 4-word X30-saving trampolines")
        if name == "audit":
            command.add_argument("--input", type=Path, required=True)
            command.add_argument("--report", type=Path)
            command.add_argument("--strict", action="store_true",
                                 help="exit 2 when the image retains instructions the target lacks")
            continue
        command.add_argument("--plain-pointer-abi", action="store_true", required=True)
        command.add_argument("--pacga-kernel", type=Path)
        command.add_argument("--platform-identifier", type=int)
        command.add_argument("--hardened-runtime", action=argparse.BooleanOptionalAction, default=None)
        command.add_argument("--retained", choices=translate.RETAINED_POLICIES, default="report")
        command.add_argument("--universal-slice", action="store_true",
                             help="extract the arm64e slice when the input is a macOS universal binary")
        command.add_argument("--strip-cms-to-adhoc", action="store_true",
                             help="stage a CMS-signed binary as an equal-length ad-hoc image before translating")
        if name == "translate":
            command.add_argument("--input", type=Path, required=True)
            command.add_argument("--output", type=Path, required=True)
            command.add_argument("--report", type=Path, required=True)
            command.add_argument("--apple-trust-cache", type=Path, action="append", default=[])
        else:
            command.add_argument("--original", type=Path, required=True)
            command.add_argument("--translated", type=Path, required=True)
            command.add_argument("--report", type=Path, required=True, help="the existing translation report")
    cache_cmd = commands.add_parser("cache-audit", help="audit images in a split arm64e dyld shared cache")
    cache_cmd.add_argument("--target", required=True)
    cache_cmd.add_argument("--cache", type=Path, required=True)
    cache_cmd.add_argument("--image", action="append", dest="images",
                           help="image path inside the cache (repeatable; defaults to all images)")
    cache_cmd.add_argument("--pacga-policy", choices=POLICIES, default="reject")
    cache_cmd.add_argument("--share-helpers", action=argparse.BooleanOptionalAction, default=True)
    cache_cmd.add_argument("--jobs", type=int, default=1)
    cache_cmd.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    if args.command == "targets":
        _dump({name: item.summary() for name, item in sorted(targets.catalog().items())}, None)
        return 0
    target = targets.load(args.target)
    if args.command == "cache-audit":
        report = cache_audit.audit_cache(
            args.cache, target, image_paths=args.images,
            pacga_policy=args.pacga_policy, share_helpers=args.share_helpers, jobs=args.jobs,
        )
        _dump(report, args.report)
        if args.report is not None:
            print(json.dumps(dict(
                target=target.name, audited_images=report["audited_images"],
                subcaches=len(report["subcaches"]),
                total_subcache_pool_bytes=report["total_subcache_pool_bytes"],
            )))
        return 0
    if args.command == "audit":
        data, fat = thin_arm64e(args.input.read_bytes())
        try:
            report = translate.audit_userland(data, target=target, pacga_policy=args.pacga_policy,
                                              share_helpers=args.share_helpers)
        except UnsupportedMachO as error:
            raise MachOError(f"{error} ({error.format})") from error
        report.update(input_name=args.input.name, universal_slice=fat)
        _dump(report, args.report)
        if args.report is not None:
            print(json.dumps(_summary(report["sosetta"])))
        return 2 if args.strict and not report["sosetta"]["native_on_target"] else 0
    options = dict(plain_pointers=args.plain_pointer_abi, retained=args.retained,
                   share_helpers=args.share_helpers, strip_cms_to_adhoc=args.strip_cms_to_adhoc,
                   pacga_policy=args.pacga_policy, pacga_kernel=args.pacga_kernel,
                   platform_identifier=args.platform_identifier, hardened_runtime=args.hardened_runtime)
    if args.command == "verify":
        # Translation is a pure function of the input, the options and these
        # sources, so recomputing it is the complete check of a stored result.
        recorded = json.loads(args.report.read_text(encoding="utf-8"))
        raw_original = args.original.read_bytes()
        raw_original, _ = thin_arm64e(raw_original) if args.universal_slice else (raw_original, None)
        output, report = translate.translate_userland(raw_original, target=target, **options)
        stored = args.translated.read_bytes()
        checks = dict(image_identical=output == stored,
                      output_sha256=recorded.get("output_sha256") == report["output_sha256"],
                      cdhash=recorded.get("cdhash") == report["cdhash"],
                      sosetta=recorded.get("sosetta") == json.loads(json.dumps(report["sosetta"])))
        print(json.dumps(dict(verified=all(checks.values()), checks=checks,
                              output_sha256=report["output_sha256"]), sort_keys=True))
        return 0 if all(checks.values()) else 2
    if args.output.exists() or args.output.resolve() in (args.input.resolve(), args.report.resolve()):
        raise ValueError("translate needs a new output separate from input and report")
    raw_input = args.input.read_bytes()
    raw_input, fat = thin_arm64e(raw_input) if args.universal_slice else (raw_input, None)
    with route_a.staged_new_outputs(args.output, args.report) as (output_stage, report_stage):
        output, report = translate.translate_userland(raw_input, target=target, **options)
        route_a.add_trust_entry(report, args.apple_trust_cache)
        report.update(input_name=args.input.name, output_name=args.output.name, universal_slice=fat)
        output_stage.write_bytes(output)
        report_stage.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(dict(_summary(report["sosetta"]), instruction_edits=report["instruction_edits"],
                          output_sha256=report["output_sha256"], cdhash=report["cdhash"],
                          os_boot_verified=report["os_boot_verified"])))
    return 0


def run():
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error, ImportError, KeyError, IndexError) as error:
        print(f"sosetta: {error}", file=sys.stderr)
        raise SystemExit(2)
