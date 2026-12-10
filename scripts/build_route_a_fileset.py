#!/usr/bin/env python3
"""Emit an ordinary-pointer kernel collection using fixed XnuPrelink sources.

Real provider code is CFG-proven before conversion. The selected dependency
closure, exact-input binding map, stack ABI, chain representation and final
FIPS seals must all agree before a candidate is written. This host build does
not qualify the result's target ISA, loader, provider runtime or OS boot.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import struct
import sys

from route_a_fileset_native import ordinary_native, offset_fixups, require, MASK64
from route_a_fileset_image import header, member, kernel_fixups, function_starts
from route_a_fileset_providers import conversion_edits, apply_edits
import route_a_native_provider_imports as provider_imports
import route_a_fileset_gap as prelink_gap

UPSTREAM_REVISION = "34c80648e10bb08c13c44502e165fab37342049f"
PINS = {
    "kc_image.py": "0827ad4e5eabcfeca74aa8606cbc1e0cd56dfba577be0334b662c930b11355c5",
    "fileset_shape.py": "485aff638dd7f0a97db0b3d58fac4c71256fbe5eb959368b16353d7c69c3f8b7",
    "fileset_match.py": "6de3415a841e461b7ee2afb3519f4158982013b6be30fbe8710d98fa31437c31",
    "fileset_names.py": "6c6bd6cdf8f4029c13afb8c116d8069fbd8ed8f408ef66dec0b90b51fdc3da80",
    "fileset_layout.py": "85e23971aab0342896ead15069ae309272f5a08bcfa21a68e599ff3b5e672151",
    "fileset_emit.py": "8af10b5c675edfb9dc4dcc9b064d4ee269c049c27211a78173f016974162c77d",
    "fileset_segmented.py": "bbefc290f5b5c02bbd740aaf8de6d940ea1101c3c62add75926267888beb1794",
    "fixtures/fileset-23F84-symbols.json": "63ebc5b6e549baf22898a070b7c2f9ebe8aa27505cd5effd9facf2c77f9ef644",
    "fixtures/fileset-24A446-route-a-reviewed-symbols.json": "bbc190f3a3b072ed28d508eba8a8fc14b51ef6c80c85bfe5e4ce4021c5c7cafd",
    "fixtures/fileset-24A446-symbols.json": "026fb497af4d9bc3afc28b6a22be3210ba52ae0c4b5193ce9b34a4b72792b5d8",
    "fixtures/fileset-26C5035r-symbols.json": "a64c88831bff91b21c0214726683211a348e31b3caba3e0f7e35c562b7f93e49",
}

AMFI_PROVIDER = "com.apple.driver.AppleMobileFileIntegrity"
AMFI_INITIALIZER = 0xfffffe00092551ac
AMFI_SOURCE_SHA256 = "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a"
AMFI_FUNCTIONS = (
    (AMFI_INITIALIZER, 32, "e95dda726d6b3d179964cbae7aff68df0554709ebdd7a0dd0e670d70ac8df167"),
    (0xfffffe00092549f4, 1452, "a94f195c9326d2e784598a52c3d3c35a15da486882e71c8fde886b715783afa6"),
)

# Independently read from the named 26C5035r kernelcache.release.mac17j.
# These are the actual int wrapper, its complete void callee and the complete
# interface-registration helper that callee invokes. No address is a new CFG
# root: each must already be a linker-authored function in the selected member.
MACOS_AMFI_INITIALIZER = 0xfffffe0009840dd4
MACOS_AMFI_SOURCE_SHA256 = "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9"
MACOS_AMFI_FUNCTIONS = (
    (MACOS_AMFI_INITIALIZER, 32, "6fcf262e226627b6b5957dc1a5f3d99c9eb3a4016003f136e8ae986b87f98d23"),
    (0xfffffe00098401a4, 1940, "308f81927ff09d093ac6eb2188357654c75f537fcbd1259a3e48a7a30c4dc5b8"),
    (0xfffffe000983aebc, 232, "d7b09aef3c5360f7f7be6ab6929defbec7cf7fae1250dcfc7af3f8b5fcb0367c"),
)
MACOS_AMFI_SYMBOLS = (
    "_amfi_register_mac_policy",
    "__ZL35_initializeAppleMobileFileIntegrityv",
    "_initializeCoreEntitlementsSupport",
)

# The same 26C5035r AMFI in kernelcache.release.vma2 (VirtualMac2,1), for the
# QEMU M1 lane only. Read from vma2's own symbols and bytes.
# probe_route_a_vma2_iostorage_identity.py proves the member is mac17j's code
# and data at other addresses, and that these are the reviewed functions
# above moved by its __TEXT_EXEC shift. Bodies that encode an address have
# new digests; the 32-byte wrapper has none and keeps its digest.
VMA2_AMFI_INITIALIZER = 0xfffffe0008640b44
VMA2_AMFI_SOURCE_SHA256 = "afaf59fa53f9345e092511e5e9f07b7a6c53a17ca29c596525f3837d9baa52a8"
VMA2_AMFI_FUNCTIONS = (
    (VMA2_AMFI_INITIALIZER, 32, "6fcf262e226627b6b5957dc1a5f3d99c9eb3a4016003f136e8ae986b87f98d23"),
    (0xfffffe000863ff14, 1940, "dba9bc69af988dad0b69ddd52ed98e5b0965a37d93a373a56115b0d515252b82"),
    (0xfffffe000863ac2c, 232, "26aa7340f7c44f57bd3a21819c4a52658e53d3c2a64af74f4f466dbfceccd7fb"),
)

# One reviewed ABI per named macOS collection. The wrapper calls the void
# initializer, which reaches the interface and MAC-policy registrations.
MACOS_AMFI_PROFILES = {
    MACOS_AMFI_SOURCE_SHA256: dict(
        target_profile="macos-27.3-26C5035r", initializer=MACOS_AMFI_INITIALIZER,
        functions=MACOS_AMFI_FUNCTIONS,
        registration_path=dict(initializer_to_interfaces_call=0xfffffe0009840494,
                               amfi_interface_register_call=0xfffffe000983af70,
                               amfi_core_entitlements_register_call=0xfffffe000983af7c,
                               mac_policy_register_call=0xfffffe00098408b0)),
    VMA2_AMFI_SOURCE_SHA256: dict(
        target_profile="macos-27.3-26C5035r-vma2", initializer=VMA2_AMFI_INITIALIZER,
        functions=VMA2_AMFI_FUNCTIONS,
        registration_path=dict(initializer_to_interfaces_call=0xfffffe0008640204,
                               amfi_interface_register_call=0xfffffe000863ace0,
                               amfi_core_entitlements_register_call=0xfffffe000863acec,
                               mac_policy_register_call=0xfffffe0008640620)),
}


def early_security_identity(early):
    """Keep the two reviewed sources and original callback ABIs distinct."""
    if early == {AMFI_PROVIDER: AMFI_INITIALIZER}:
        return AMFI_SOURCE_SHA256, AMFI_FUNCTIONS
    for source_sha256, profile in MACOS_AMFI_PROFILES.items():
        if early == {AMFI_PROVIDER: profile["initializer"]}:
            return source_sha256, profile["functions"]
    raise ValueError("early security initializer has no reviewed ABI identity")


def review_early_security(raw, root, closure, early):
    """Admit the reviewed original int wrapper, never its void callee or a guess."""
    if not early:
        return {}
    source_sha256, functions = early_security_identity(early)
    require(hashlib.sha256(raw).hexdigest() == source_sha256,
            "early security initializer source identity differs")
    require(AMFI_PROVIDER in closure, "early initializer is outside selected dependency closure")
    item = member(raw, root, AMFI_PROVIDER)
    starts = sorted(function_starts(raw, item))
    records = []
    for address, size, digest in functions:
        require(address in starts and starts.index(address) + 1 < len(starts),
                "reviewed initializer is not a complete linker-authored function")
        require(starts[starts.index(address) + 1] - address == size,
                "reviewed initializer function extent differs")
        offset = item.offset(address, size)
        require(hashlib.sha256(raw[offset:offset + size]).hexdigest() == digest,
                "reviewed initializer function bytes differ")
        records.append(dict(address=hex(address), size=size, sha256=digest))
    report = dict(provider=AMFI_PROVIDER, functions=records, conversion_roots_added=False,
                  contract="original int wrapper calls complete original void initializer; native OSKext security owner must invoke after successful kmod start before mac_late")
    profile = MACOS_AMFI_PROFILES.get(source_sha256)
    if profile is not None:
        names = provider_imports.symbols(raw, item)
        for (address, _, _), name, record in zip(functions, MACOS_AMFI_SYMBOLS, records):
            found = names.get(name, [])
            require(len(found) == 1 and found[0]["kind"] & 0xe == 0xe and found[0]["value"] == address,
                    "named macOS initializer identity differs")
            record["symbol"] = name
        wrapper = item.offset(profile["initializer"], 32)
        call, result = struct.unpack_from("<2I", raw, wrapper + 16)
        immediate = call & 0x3ffffff
        if immediate & 0x2000000:
            immediate -= 0x4000000
        require(call & 0xfc000000 == 0x94000000 and
                profile["initializer"] + 16 + immediate * 4 == functions[1][0] and result == 0x52800000,
                "macOS wrapper no longer calls the original initializer then returns int zero")
        path = {key: hex(value) for key, value in profile["registration_path"].items()}
        report.update(target_profile=profile["target_profile"], source_sha256=source_sha256,
                      registration_path=dict(path, original_once_lock_and_error_paths_retained=True))
    return report


def load_upstream(directory):
    directory = directory.resolve(strict=True)
    for filename, digest in PINS.items():
        path = directory / filename
        require(path.resolve().is_relative_to(directory) and
                hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                "fixed XnuPrelink source differs: " + filename)
    require({str(path.relative_to(directory)) for path in (directory / "fixtures").glob("fileset-*-symbols.json")}
            == {name for name in PINS if name.startswith("fixtures/")}, "XnuPrelink fixture inventory differs")
    modules = {}
    for filename in PINS:
        if "/" in filename:
            continue
        name = Path(filename).stem
        spec = importlib.util.spec_from_file_location(name, directory / filename)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        modules[name] = module
    return modules


def clear_authentication(data):
    """Keep format 8 and its next fields; only plain-pointer metadata survives."""
    root = header(data)
    before = kernel_fixups(data, root)
    auth_mask = (1 << 63) | (((1 << 19) - 1) << 32)
    for address in before:
        offset = root.offset(address, 8)
        word, = struct.unpack_from("<Q", data, offset)
        struct.pack_into("<Q", data, offset, word & ~auth_mask)
    after = kernel_fixups(data, root, ordinary=True)
    require({site: value[0] for site, value in before.items()} ==
            {site: value[0] for site, value in after.items()}, "plain conversion changed a pointer target")
    return dict(sites=len(after), authenticated_sites_removed=sum(value[1] for value in before.values()),
                output_authenticated_sites=0, pointer_format=8)


def seal_final_image(data):
    """Seal final mapped __text bytes, after every code and pointer edit."""
    root, seals = header(data), {}
    for identifier in root.entries:
        item = member(data, root, identifier)
        fields = [s for s in item.sections if s["name"] == "__fips_hmacs"]
        if not fields:
            continue
        code = [s for s in item.sections if (s["segment"], s["name"]) == ("__TEXT_EXEC", "__text")]
        require(len(fields) == 1 and fields[0]["size"] == 32 and len(code) == 1,
                identifier + ": unsupported final FIPS HMAC geometry")
        code_at, field_at = item.offset(code[0]["addr"], code[0]["size"]), item.offset(fields[0]["addr"], 32)
        digest = hmac.new(b"\0", data[code_at:code_at + code[0]["size"]], hashlib.sha256).digest()
        data[field_at:field_at + 32] = digest
        seals[identifier] = dict(sha256=digest.hex(), code_bytes=code[0]["size"],
                                 code_fileoff=code_at, field_fileoff=field_at)
    require("com.apple.kernel" in seals, "native kernel lacks its final POST HMAC field")
    return seals


def verify_seals(data, expected):
    root = header(data)
    for identifier, record in expected.items():
        item = member(data, root, identifier)
        code = [s for s in item.sections if (s["segment"], s["name"]) == ("__TEXT_EXEC", "__text")]
        fields = [s for s in item.sections if s["name"] == "__fips_hmacs"]
        require(len(code) == len(fields) == 1 and fields[0]["size"] == 32, "final HMAC sections changed")
        start = item.offset(code[0]["addr"], code[0]["size"])
        field = item.offset(fields[0]["addr"], 32)
        digest = hmac.digest(b"\0", data[start:start + code[0]["size"]], "sha256")
        require(digest == data[field:field + 32] and digest.hex() == record["sha256"],
                identifier + ": final HMAC verification failed")


def emit(raw, native_data, payload, roots, upstream, *, early_security_init=None,
         native_provider_contract=None):
    modules = load_upstream(upstream)
    image_module, base, segmented = modules["kc_image"], modules["fileset_emit"], modules["fileset_segmented"]
    inputs = base.validate_map(raw, native_data, payload)
    require(payload.get("matcher_version") == modules["fileset_match"].MATCHER_VERSION and
            payload.get("matcher_signature") == modules["fileset_names"].expected_signature(payload),
            "pairing predates fixed XnuPrelink checks")
    require(roots and all(root and not root.startswith("!") for root in roots),
            "explicit provider roots without dependency exclusions are required")
    original_root = header(raw)
    require(original_root.kind == 12, "provider source is not a fileset")
    ordinary_native(native_data)
    native = image_module.Image(native_data)
    require(native.fixups() == offset_fixups(native_data), "native pointer readers disagree")
    cache = image_module.Image(raw)
    require(cache.fixups() == kernel_fixups(raw, original_root), "collection pointer readers disagree")
    closure = base.dependency_closure(cache, roots)
    imports = provider_imports.prepare(raw, native_data, native_provider_contract, roots, closure)
    retained_startup = None
    if "com.apple.kec.corecrypto" in closure:
        from build_route_a_corecrypto import retained_startup_native_contract
        retained_startup = retained_startup_native_contract(native_data)
    edits, proof_report = conversion_edits(raw, closure, base.inline_data_ranges)
    report = dict(schema="route-a-plain-fileset-v1", inputs=inputs, closure=sorted(closure),
                  upstream_revision=UPSTREAM_REVISION, upstream_sources=PINS, provider_conversion=proof_report,
                  candidate_written=False, boot_verified=False, target_isa_audited=False,
                  runtime_qualified=False, authentication_preserved=False)
    if retained_startup is not None:
        report["retained_provider_startup"] = retained_startup
    if not proof_report["conversion_complete"]:
        return None, dict(report, status="provider_conversion_blocked")
    early = early_security_init or {}
    report["reviewed_early_security"] = review_early_security(raw, original_root, closure, early)
    pairs = {int(key, 16): int(value["native"], 16) for key, value in payload["functions"].items()}
    pairs.update({int(key, 16): int(value["native"], 16) for key, value in payload["data"].items()})
    cache, slide, personalities = base.rebase_collection(cache, native.base, closure, early, set(roots))
    pairs = {(address + slide) & MASK64: target for address, target in pairs.items()}
    site_pairs = base.reviewed_sites(inputs, native, slide)
    # A native __TEXT larger than every hole moves the retained collection up
    # by one gap after the root header; collections with room are unchanged.
    gap_size = prelink_gap.needed(cache.data, closure, native)
    report["prelink_text_gap"] = None
    if gap_size:
        require(imports is None, "native provider imports are not reviewed for a widened collection")
        widened, gap, report["prelink_text_gap"] = prelink_gap.open_gap(cache.data, gap_size)
        cache = image_module.Image(widened)
        require(cache.fixups() == kernel_fixups(widened, header(widened)), "widened collection pointer readers disagree")
        pairs = {gap.address(address): target for address, target in pairs.items()}
        site_pairs = {gap.address(site): target for site, target in site_pairs.items()}
        edits = [dict(edit, offset=gap.offset(edit["offset"])) for edit in edits]
    writer = segmented.SegmentedEmit(cache, native, pairs, closure)
    writer.site_pairs = site_pairs
    writer.stub, writer.stubbed, writer.old_starts = None, defaultdict(Counter), set(writer.old.function_starts())
    writer.place_kernel()
    writer.rewrite_native_chains()
    provider_imports.bind(writer, imports, modules["fileset_layout"].split_references, slide)
    writer.rebuild_linkedit()
    writer.rewrite_branches()
    apply_edits(writer.data, edits)
    # Verify original component seals before replacing them. This also preserves
    # upstream's validation of the original HMAC coverage contract.
    writer.seal_components()
    writer.patch_entry_header()
    writer.patch_headers()
    provider_imports.finish_symbols(writer, imports)
    report["chains"] = clear_authentication(writer.data)
    written_root = header(writer.data)
    struct.pack_into("<I", writer.data, 8, 0)
    for identifier in written_root.entries:
        item = member(writer.data, written_root, identifier)
        struct.pack_into("<I", writer.data, item.at + 8, 0)
    report["final_hmacs"] = seal_final_image(writer.data)
    verify_seals(writer.data, report["final_hmacs"])
    output = bytes(writer.data)
    final_root = header(output)
    final_fixups = kernel_fixups(output, final_root, ordinary=True)
    require(image_module.Image(output).fixups() == final_fixups, "emitted pointer readers disagree")
    if imports is not None:
        report["native_provider_imports"] = provider_imports.verify_final(output, imports, writer.layout)
    expected_members = {name for name in closure if name in original_root.entries} | {"com.apple.kernel"}
    require(set(final_root.entries) == expected_members and final_root.subtype == 0,
            "emitted fileset membership/architecture differs")
    for identifier in final_root.entries:
        require(member(output, final_root, identifier).subtype == 0, "retained member is not ordinary ARM64")
    report.update(statistics=dict(writer.report), collection_base=hex(cache.base), collection_slide=hex(slide),
                  native_original_branches=writer.original_branches, personalities_dropped=personalities,
                  early_security_init={key: hex(value) for key, value in early.items()},
                  reviewed_site_bindings={hex(site): hex(writer.layout.translate(target))
                                          for site, target in writer.site_pairs.items()},
                  missing={owner: {hex(target): count for target, count in sorted(targets.items())}
                           for owner, targets in sorted(writer.missing.items())},
                  mapping_complete=not bool(writer.missing), candidate_bytes=len(output),
                  candidate_sha256=hashlib.sha256(output).hexdigest(), final_hmac_verified=True,
                  status="mapping_blocked" if writer.missing else "emitted_plain_fileset")
    # Missing references never produce a candidate and no diagnostic stub is
    # supported here. The in-memory construction still exercises final geometry.
    return (None if writer.missing else output), report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--map", type=Path, required=True)
    parser.add_argument("--xnuprelink", type=Path, required=True)
    parser.add_argument("--root", action="append", required=True)
    parser.add_argument("--early-amfi", action="store_true",
                        help="request the hash-pinned original AMFI initializer through the existing native security owner")
    parser.add_argument("--native-provider-contract", type=Path,
                        help="reviewed original provider ABI for native linker-authored imports")
    parser.add_argument("--output", type=Path, required=True, help="fresh attempt directory")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="route-a-plain-fileset-v1", status="failed", candidate_written=False, boot_verified=False)
    try:
        image, report = emit(args.kernelcache.read_bytes(), args.native.read_bytes(),
                             json.loads(args.map.read_bytes()), args.root, args.xnuprelink,
                             early_security_init={AMFI_PROVIDER: AMFI_INITIALIZER} if args.early_amfi else None,
                             native_provider_contract=(args.native_provider_contract.read_bytes()
                                                       if args.native_provider_contract else None))
        if image is not None:
            candidate = args.output / "kernelcache.plain.macho"
            with candidate.open("xb") as stream:
                stream.write(image)
            report.update(candidate_written=True, output=str(candidate.resolve()))
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}")
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items()
                      if key not in ("provider_conversion", "upstream_sources", "missing")}, indent=2))
    return report["status"] != "emitted_plain_fileset"


if __name__ == "__main__":
    raise SystemExit(main())
