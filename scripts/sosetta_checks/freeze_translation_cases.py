#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Freeze the Python Sosetta's translations of the authored test fixtures.

Before the Python translator is removed, this records what it did on every
fixture its own tests translated, plus the PACGA ABI, signing-override and
universal/CMS cases: complete output bytes and reports (without the decoder
identity, which names the engine), or the error text where it refused. The
Rust test sosetta/crates/sosetta-core/tests/translation_cases.rs replays them.
Refuses to replace an existing file.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

from test_route_a_pacga import synthetic_kernel   # noqa: E402
from test_route_a_pipeline import signed_fixture   # noqa: E402
from sosetta import target, translate              # noqa: E402
from sosetta.cli import thin_arm64e                # noqa: E402

PACIASP, RETAA, RET = 0xD503233F, 0xD65F0BFF, 0xD65F03C0
LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3 = 0xD9408041, 0xD9400041, 0x1E7E00A3, 0xCE031041
SHA512H, SB, MRS_TPIDRRO = 0xCE608020, 0xD50330FF, 0xD53BD068
CNTVCTSS_X8, CTZ_X0_X1, IRG = 0xD53BE0C8, 0xDAC01820, 0x9AC01020
LDXR, STXR, CLREX, PACGA = 0xC85F7C20, 0xC8037C20, 0xD5033F5F, 0x9AC23020


def universal(thin: bytes) -> bytes:
    fat = struct.pack(">2I", 0xCAFEBABE, 2) + struct.pack(">5I", 0x01000007, 3, 0x100, 16, 4) + \
        struct.pack(">5I", 0x0100000C, 0x80000002, 0x4000, len(thin), 14)
    return fat.ljust(0x4000, b"\0") + thin


def specs():
    """(name, input, options); options as translate_userland takes them, plus universal_slice."""
    mixed = (PACIASP, LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3, SB, CNTVCTSS_X8, CTZ_X0_X1, SHA512H, IRG, MRS_TPIDRRO, RETAA)
    pacga = dict(pacga_policy="qarma5-svc-v1", pacga_kernel=True)
    cms = signed_fixture((PACIASP, SB, CNTVCTSS_X8, CTZ_X0_X1, RETAA), version=0x20400, page_shift=14, pages=1,
                         cms_payload=b"MACOSCMS" * 4)
    yield "islands_zero_slack", signed_fixture(mixed), {}
    yield "islands_zero_slack_reject", signed_fixture(mixed), dict(retained="reject")
    yield "no_foreign_code", signed_fixture(), {}
    yield "exclusive_sequence", signed_fixture((LDXR, LDAPUR_8, STXR, LDAPUR_8, RETAA)), {}
    yield "crowded_pool", signed_fixture((FJCVTZS,) * 30 + (RETAA,)), {}
    yield "crowded_pool_shared", signed_fixture((FJCVTZS,) * 30 + (RETAA,)), dict(share_helpers=True)
    yield "direct_callee_island", signed_fixture((LDXR, 0x94000004, STXR, LDAPUR_8, RET, FJCVTZS, CLREX, RET)), {}
    yield "unresolved_return", signed_fixture((LDXR, 0x94000004, STXR, LDAPUR_8, RET, FJCVTZS, RET)), {}
    yield "indirect_call_escape", signed_fixture((LDXR, 0xD63F0060, STXR, RET)), {}
    yield "cli_fixture", signed_fixture((PACIASP, LDAPUR_8, SB, IRG, RETAA)), {}
    yield "code_directory_16k", signed_fixture((PACIASP, LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3, RETAA),
                                               version=0x20400, page_shift=14, pages=2), {}
    yield "cms_refused_without_staging", cms, {}
    yield "cms_staged", cms, dict(strip_cms_to_adhoc=True)
    yield "universal_cms_staged", universal(cms), dict(strip_cms_to_adhoc=True, universal_slice=True)
    # The exclusive-reservation CFG shapes of the retired ExclusiveAnalysisTests, as images.
    yield "exclusive_from_callee_escapes_to_caller", signed_fixture((0x94000004, FJCVTZS, STXR, RET, LDXR, RET)), {}
    for name, word in (("blr", 0xD63F0060), ("br", 0xD61F0060), ("blraaz", 0xD63F087F), ("braaz", 0xD61F087F)):
        yield f"exclusive_unknown_{name}", signed_fixture((FJCVTZS, LDXR, word, STXR, RET)), {}
    yield "exclusive_load_falls_out_of_code", signed_fixture((FJCVTZS, LDXR)), {}
    yield "exclusive_conditional_keeps_both_paths", signed_fixture(
        (LDXR, 0xB4000063, FJCVTZS, STXR, FJCVTZS, CLREX, FJCVTZS, RET)), {}
    yield "exclusive_nested_recursive_calls", signed_fixture(
        (LDXR, 0x94000003, STXR, RET, FJCVTZS, 0x94000003, CLREX, RET, FJCVTZS, 0x97FFFFFB, CLREX, RET)), {}
    yield "exclusive_reset_by_clrex", signed_fixture((LDXR, CLREX, 0xD63F0060, FJCVTZS, RET)), {}
    yield "exclusive_reset_by_store", signed_fixture((LDXR, STXR, 0xD63F0060, FJCVTZS, RET)), {}
    yield "exclusive_no_local_load", signed_fixture((0xD63F0060, FJCVTZS, RET)), {}
    yield "pacga_admitted", signed_fixture((PACGA, 0xD65F0FFF)), pacga
    yield "pacga_in_reservation", signed_fixture((LDXR, PACGA, STXR, 0xD65F0FFF)), pacga
    yield "pacga_call_escape", signed_fixture((LDXR, 0xD63F0060, STXR, PACGA, 0xD65F0FFF)), pacga
    yield "pacga_svc_collision", signed_fixture((0xD4100001, PACGA, 0xD65F0FFF)), pacga
    yield "pacga_without_kernel", signed_fixture((PACGA, 0xD65F0FFF)), dict(pacga_policy="qarma5-svc-v1")
    yield "pacga_rejected", signed_fixture((PACGA, 0xD65F0FFF)), {}
    yield "platform_and_hardened", signed_fixture((PACIASP, LDAPUR_8, RETAA)), dict(platform_identifier=7,
                                                                                    hardened_runtime=True)
    yield "runtime_cleared", signed_fixture((PACIASP, RETAA)), dict(hardened_runtime=False)


def freeze(kernel_path: Path) -> dict:
    llvm = shutil.which("llvm-mc")
    if llvm is None:
        raise ValueError("llvm-mc is required for the Python reference")
    target_cpu = target.load("sm8250-kryo585")
    kernel = synthetic_kernel()
    kernel_path.write_bytes(kernel)
    cases, decoders = [], set()
    for name, data, options in specs():
        options = dict(options)
        case = dict(name=name, input_hex=data.hex(), input_sha256=hashlib.sha256(data).hexdigest(),
                    options={key: value for key, value in options.items()})
        if options.pop("pacga_kernel", False):
            options["pacga_kernel"] = kernel_path
            case["pacga_kernel_hex"] = kernel.hex()
        working = thin_arm64e(data)[0] if options.pop("universal_slice", False) else data
        try:
            output, report = translate.translate_userland(working, target=target_cpu, plain_pointers=True, **options)
        except ValueError as error:
            case.update(result="rejected", python_error=str(error))
        else:
            report = json.loads(json.dumps(report, default=str))
            decoders.add(json.dumps(report["sosetta"].pop("decoder"), sort_keys=True))
            case.update(result="translated", output_hex=output.hex(), output_sha256=hashlib.sha256(output).hexdigest(),
                        report=report)
        cases.append(case)
    if len(decoders) != 1:
        raise ValueError("the Python reference used more than one decoder")
    if len(decoders) != 1:
        raise ValueError("the Python reference used more than one decoder")
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    return dict(schema="sosetta-python-translation-cases-v1",
                scope="authored public fixtures; host translation only; reports without sosetta.decoder",
                reference=dict(commit=head, script="scripts/sosetta_checks/freeze_translation_cases.py",
                               capstone_version=importlib.metadata.version("capstone"),
                               python_decoder=json.loads(decoders.pop())),
                cases=cases, os_boot_verified=False, physical_device_tested=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        result = freeze(Path(directory) / "kernel")
    text = json.dumps(result, ensure_ascii=True, indent=1, sort_keys=True) + "\n"
    with args.output.open("x") as stream:
        stream.write(text)
    print(json.dumps(dict(cases=len(result["cases"]), bytes=len(text),
                          translated=sum(c["result"] == "translated" for c in result["cases"]))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
