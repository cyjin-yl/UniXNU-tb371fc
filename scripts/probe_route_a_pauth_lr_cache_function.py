#!/usr/bin/env python3
"""Check one original libunwind function through the strict Route A decoder.

The fixed VA selects a recorded observation. Image.roots() must independently
declare it as an unwind-covered function start, and the next declared start
must bound the same 36 bytes. No cache-wide pointer/declaration census, owner
proof, rewrite, target execution or complete-domain admission is performed.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import struct
import sys
import time

import capstone
import numpy as np

from arm64_lowering import instructions as isa, pacga
from route_a_zeta import zeta_dyld_cache as dc
from route_a_zeta import zeta_llvm_oracle as llvm
from route_a_zeta import zeta_userland_code as cfg
from route_a_zeta import zeta_userland_pauth as pauth

ROOT = Path(__file__).resolve().parents[1]
OWNER = "/usr/lib/system/libunwind.dylib"
IMAGE_VA = 0x2C294F000
START, END = 0x2C2955824, 0x2C2955848
SLICE_SHA256 = "6998b917336e9b84cfc9a10ddd4c9a4ff036c7c63a86950c4e891f0ce03105b0"
MAIN_UUID = "ce33b2ba2ebb3b58a04e1953e12112ae"
MEMBER_UUID = "dbad0e32684630b1975af2333de7d105"
SOURCE_FILES = (
    "scripts/probe_route_a_pauth_lr_cache_function.py",
    "scripts/arm64_lowering/__init__.py",
    "scripts/arm64_lowering/instructions.py",
    "scripts/arm64_lowering/pacga.py",
    "scripts/route_a_zeta/__init__.py",
    "scripts/route_a_zeta/zeta_dyld_cache.py",
    "scripts/route_a_zeta/zeta_elf_tools.py",
    "scripts/route_a_zeta/zeta_llvm_oracle.py",
    "scripts/route_a_zeta/zeta_userland_code.py",
    "scripts/route_a_zeta/zeta_userland_pauth.py",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def source_snapshot():
    result = {}
    for name in SOURCE_FILES:
        raw = (ROOT / name).read_bytes()
        result[name] = {"bytes": len(raw), "sha256": digest(raw)}
    return result


def generation(fd):
    st = os.fstat(fd)
    return dict(dev=st.st_dev, ino=st.st_ino, size=st.st_size,
                mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns)


def preflight_main(path):
    """Bound the metadata reader before it opens the 77 declared subcaches."""
    with path.open("rb") as stream:
        before = generation(stream.fileno())
        header = stream.read(0x1C8)
        require(generation(stream.fileno()) == before, "main cache changed during header read")
    require(before["size"] == 786432 and len(header) == 0x1C8,
            "unexpected main-cache size/header")
    require(header[:16] == b"dyld_v1  arm64e\0" and header[0x58:0x68].hex() == MAIN_UUID,
            "unexpected original main-cache identity")
    require(struct.unpack_from("<I", header, dc.HEADER_SUBCACHES + 4)[0] == 77,
            "unexpected subcache count")
    require(struct.unpack_from("<I", header, dc.HEADER_IMAGES + 4)[0] == 4654,
            "unexpected image count")
    return before


def declared_interval(image):
    """Select an existing metadata root; never manufacture a code entry."""
    strong, weak, starts = image.roots()
    require(START in starts, "target is not an LC_FUNCTION_STARTS entry")
    require(START in strong, "target lacks nonzero compact-unwind coverage")
    following = sorted(address for address in starts if address > START)
    require(following and following[0] == END,
            "next declared function start differs from the recorded 36-byte boundary")
    sections = [section for section in image.instruction_sections()
                if section["addr"] <= START and END <= section["addr"] + section["size"]]
    require(len(sections) == 1, "function is not contained in one instruction section")
    section = sections[0]
    require(section["segment"] == "__TEXT" and section["name"] == "__text",
            "function is outside the expected __TEXT,__text section")
    return section, starts, {
        "entry": hex(START), "next_declared_entry": hex(END),
        "entry_from_lc_function_starts": True, "nonzero_unwind_coverage": True,
        "strong_root_count": len(strong), "weak_root_count": len(weak),
        "declared_start_count": len(starts),
        "declared_starts_sha256": digest(json.dumps(sorted(starts), separators=(",", ":")).encode()),
    }


def verify_slice(raw):
    require(len(raw) == END - START, "original function slice is not 36 bytes")
    require(digest(raw) == SLICE_SHA256, "original function slice SHA-256 differs")


def analyze_slice(raw, starts):
    """Strict local CFG from the already-validated, real metadata entry."""
    verify_slice(raw)
    require(START in starts and END in starts, "function metadata was not retained")
    sections = [dict(addr=START, offset=0, size=len(raw))]

    def offset(address, length=4):
        require(START <= address and length >= 0 and address + length <= END,
                "function read leaves its declared interval")
        return address - START

    insns = cfg.decode(raw, sections, cfg.llvm_oracle)
    result = cfg.walk(insns, raw, offset, (START,), set(), set(), True, starts,
                      section_ends={END})
    require(result is not None, "strict function CFG was rejected")
    proven, tables, anomalies = result
    require(proven == set(range(START, END, 4)) and not tables and not anomalies,
            "strict walk does not cover exactly the nine original instructions")
    require(all(mnemonic not in cfg.CALLS + cfg.INDIRECT for mnemonic, _ in insns.values()),
            "bounded function unexpectedly requires call/computed-target closure")
    require(insns[END - 4] == ("ret", ""), "function lacks its expected ordinary return")
    words = struct.unpack("<9I", raw)
    edits = []
    for index in pauth.candidate_indices(np.array(words, dtype=np.uint32)):
        index = int(index)
        pc, word = START + 4 * index, words[index]
        name, replacement = isa.lower(word, plain_pointers=True, pacga_policy="reject")
        require(pc in proven and insns[pc][0] == name.lower(), "census/CFG/lowering disagree")
        edits.append((pc, word, replacement))
    require(edits == [(START + 16, 0xDAC1BFFE, isa.NOP),
                      (START + 24, 0xDAC10528, isa.NOP)], "unexpected function edit proposal")
    admission = pacga.exclusive_edit_admission(insns, proven, tables, edits, selected="reject")
    require(admission["admitted"] and not admission["introduced_exception_addresses"]
            and not admission["live_state_escapes"] and not admission["blocked"],
            "bounded function has an unsupported monitor effect")
    return {
        "strict": True, "instruction_count": len(proven),
        "entry_source": "validated Image.roots() unwind-covered LC_FUNCTION_STARTS entry",
        "external_coverage_used": False, "whole_owner_pointer_census_performed": False,
        "instructions": [dict(va=hex(pc), word=f"0x{words[(pc - START) // 4]:08x}",
                              mnemonic=insns[pc][0], operands=insns[pc][1]) for pc in sorted(proven)],
        "proposed_edits": [dict(va=hex(pc), original=f"0x{word:08x}", replacement=f"0x{new:08x}",
                                mnemonic=isa.describe(word)["mnemonic"]) for pc, word, new in edits],
        "exclusive_effects_for_this_fragment_only": admission,
    }


def probe(cache_path, report):
    before_source = source_snapshot()
    report["source_pins"] = before_source
    main_generation = preflight_main(cache_path)
    with ExitStack() as stack:
        cache = dc.Cache(cache_path)
        for member in cache.files:
            stack.callback(member.close)
        require(len(cache.files) == 78 and len(cache.images) == 4654, "cache inventory differs")
        require(cache.files[0].opened_generation == main_generation,
                "main cache changed between header check and parser open")
        cache.check_opened_generations()
        matches = [(index, address) for index, (address, path) in enumerate(cache.images) if path == OWNER]
        require(len(matches) == 1 and matches[0][1] == IMAGE_VA, "libunwind image declaration differs")
        image = dc.Image(cache, IMAGE_VA, OWNER)
        section, starts, entry = declared_interval(image)
        file_index, file_offset, room = cache.locate(START)
        member = cache.files[file_index]
        require(file_index == section["file"] == 73 and room >= END - START,
                "function mapping differs from its declared instruction section")
        require(member.path.name == "dyld_shared_cache_arm64e.73"
                and member.opened_generation["size"] == 130416640
                and member.data[0x58:0x68].hex() == MEMBER_UUID, "libunwind subcache identity differs")
        report["input"] = {
            "cache": str(cache_path), "main_uuid": MAIN_UUID, "runtime_member_count": len(cache.files),
            "cache_access": "metadata enumeration and read-only sparse mmap of all 78 runtime members",
            "mapped_cache_bytes": sum(item.opened_generation["size"] for item in cache.files),
            "image_count": len(cache.images), "owner": OWNER, "image_index": matches[0][0],
            "image_va": hex(IMAGE_VA), "section": section, "root_evidence": entry,
            "opened_members": [dict(name=item.path.name, uuid=item.data[0x58:0x68].hex(),
                                    **item.opened_generation) for item in cache.files],
            "full_cache_content_hash_verified": False,
        }
        # Reading each word through Cache.locate also checks the original VA-to-file mapping.
        raw = b"".join(cache.read(pc, 4) for pc in range(START, END, 4))
        verify_slice(raw)
        report["original_slice"] = dict(start=hex(START), end=hex(END), bytes=len(raw),
                                        member=member.path.name, file_offset=file_offset,
                                        sha256=digest(raw), expected_sha256=SLICE_SHA256)
        with llvm.session() as decoder:
            identity = decoder.manifest()
            require(identity is not None and re.search(r"\bLLVM version 19\.", identity["version"]),
                    "this probe requires an identified LLVM 19 llvm-mc")
            report["decoder"] = identity
            decoded = cfg.llvm_oracle({0xDAC1BFFE})
            require(decoded == {0xDAC1BFFE: ("autib171615", "")}, "exact PAuth-LR oracle result differs")
            report["function_cfg"] = analyze_slice(raw, starts)
            decoder.verify()
        require(b"".join(cache.read(pc, 4) for pc in range(START, END, 4)) == raw,
                "function bytes changed during analysis")
        cache.check_opened_generations()
        report["input_generations_unchanged"] = True
    require(source_snapshot() == before_source, "producer source changed during analysis")
    report["source_unchanged"] = True
    report["cleanup_completed"] = True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path, help="original main cache; subcaches alongside")
    parser.add_argument("--output", required=True, type=Path, help="new JSON report in an existing owned directory")
    parser.add_argument("--plain-pointers", required=True, action="store_true",
                        help="explicitly select the process-wide plain-pointer compatibility contract")
    args = parser.parse_args(argv)
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error("--output must be new and its parent directory must already exist")
    started = time.monotonic()
    report = {
        "schema": "route-a-pauth-lr-cache-function-v1", "status": "started",
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scope": "one metadata-declared 36-byte original libunwind function",
        "plain_pointer_abi_explicit": args.plain_pointers, "authentication_preserved": False,
        "original_function_static_verified": False, "whole_owner_verified": False,
        "whole_cache_verified": False, "conversion_domain_admitted": False,
        "cache_rewritten": False, "target_executed": False, "guest_executed": False,
        "os_boot_verified": False, "cleanup_completed": False,
        "cache_wide_slide_targets_scanned": False, "cache_wide_declarations_scanned": False,
        "python": sys.version, "capstone": capstone.__version__, "numpy": np.__version__,
    }
    try:
        probe(args.cache, report)
        report.update(status="verified-bounded-original-function", original_function_static_verified=True)
        returncode = 0
    except Exception as error:
        report.update(status="failed", error=dict(type=type(error).__name__, message=str(error)))
        returncode = 1
    report.update(seconds=time.monotonic() - started, maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(dict(status=report["status"], report=str(args.output),
                          original_function_static_verified=report["original_function_static_verified"])))
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())
