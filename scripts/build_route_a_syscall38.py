#!/usr/bin/env python3
"""Prepare a new signed owned init for one namespace-zero syscall-38 observation.

This only builds and checks an input. It never creates a root, launches QEMU,
observes XNU dispatch, or promotes the earlier synthetic dyld fragment model.
The fixed owner identifier is preserved; the new bytes and cdhash are separate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time
import traceback

from route_a_nontpro_xnu import SelectedMachO
from route_a_userspace_init.build_static_macho import build, text_from_object
from route_a_userspace_init.verify_static_macho import verify

SYMBOLS = (
    "_route_a_init_start",
    "_route_a_code_end",
    "_route_a_syscall38_setup",
    "_route_a_syscall38_svc",
    "_route_a_syscall38_after",
    "_route_a_syscall38_continue",
)
# Independently encoded ordinary A64 instructions, including the exact stack
# slot setup. No source spelling or report-provided mnemonic is trusted here.
SETUP_WORDS = (
    0xd280142b, 0x910283e3, 0xa9080feb, 0xd280164c,
    0xd280186d, 0xa90937ec, 0xd2801a8e, 0xa90a3bff,
    0x910223e3, 0xd2800000, 0xd28a2a21, 0xd2800002,
    0xd28004d0, 0xd2830312, 0xd2b20009, 0xd51b4209,
)
POST_WORDS = (0xd53b4209, 0xa90407e0, 0xa9050fe9)
SVC_WORD = 0xd4001001
INPUT_NZCV = 0x90000000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    after = path.stat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "input generation changed while hashing: " + str(path))
    return {"path": str(path), "bytes": after.st_size, "sha256": digest.hexdigest()}


def audit_syscall38_code(code, symbols):
    """Check the owned code input and fixed SVC contract; no runtime claim."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    require(type(code) is bytes and 0 < len(code) <= 65536 and len(code) % 4 == 0,
            "invalid bounded owned code")
    require(set(symbols) == set(SYMBOLS), "missing or surplus owned code symbols")
    require(all(type(v) is int and 0 <= v <= len(code) and v % 4 == 0
                for v in symbols.values()), "invalid owned code symbol offset")
    setup, svc, after, continuation = [symbols[n] for n in SYMBOLS[2:]]
    require(symbols["_route_a_init_start"] == 0 and
            symbols["_route_a_code_end"] == len(code) and
            0 < setup < svc < after < continuation < len(code),
            "owned code boundaries or observation order differ")
    require(svc - setup == len(SETUP_WORDS) * 4 and
            code[setup:svc] == struct.pack("<16I", *SETUP_WORDS),
            "syscall-38 input setup differs")
    require(after == svc + 4 and struct.unpack_from("<I", code, svc)[0] == SVC_WORD,
            "owned SVC or immediate post-SVC location differs")
    require(code[after:after + 12] == struct.pack("<3I", *POST_WORDS),
            "post-SVC snapshot must precede NZCV read and result stores")
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    instructions = list(decoder.disasm(code, 0))
    require(sum(i.size for i in instructions) == len(code) and
            all(i.size == 4 for i in instructions), "owned code has an undecoded word")
    prefixes = ("pac", "aut", "xpac", "bti", "braa", "brab", "blraa", "blrab",
                "retaa", "retab", "eretaa", "eretab", "ldraa", "ldrab")
    require(not any(i.mnemonic.startswith(prefixes) for i in instructions),
            "owned code contains a pointer-authentication instruction")
    traps = [i.address for i in instructions if i.mnemonic == "svc"]
    require(len(traps) == 7 and svc in traps and
            all(struct.unpack_from("<I", code, at)[0] == SVC_WORD for at in traps),
            "owned Darwin SVC inventory differs")
    return {
        "code_bytes": len(code),
        "code_sha256": sha(code),
        "decoded_instructions": len(instructions),
        "darwin_svc_offsets": traps,
        "symbols": dict(symbols),
        "syscall_number": 38,
        "namespace": 0,
        "input_registers": {"x0": 0, "x1": 0x5151, "x2": 0, "x16": 38, "x18": 0x1818},
        "input_nzcv": hex(INPUT_NZCV),
        "x3_stack_offset": 0x88,
        "protected_stack": {
            "offset": 0x80, "bytes": 48,
            "words": [0xa1, {"sp_plus": 0xa0}, 0xb2, 0xc3, 0, 0xd4],
            "claim_after_runtime_observation": "pre-and-post bytes unchanged",
        },
        "result_storage": {"offset": 0x40, "bytes": 32},
        "expected_errno": 45,
        "expected_x1": 0,
        "expected_carry": True,
        "expected_ordinary_x18_policy": "observe actual gate; owned input requests no preservation",
        "actual_xnu_dispatch_verified": False,
        "guest_executed": False,
    }


def reject_modified_inputs(image, code, symbols):
    rejected = []
    for name, offset in (("header", 20), ("code", 0x4000),
                         ("padding", 0x1000), ("signature-hash", len(image) - 1)):
        changed = bytearray(image)
        changed[offset] ^= 1
        try:
            verify(bytes(changed))
        except (ValueError, struct.error):
            rejected.append(name)
        else:
            raise ValueError("signed input corruption accepted: " + name)
    for name, offset, word in (
        ("namespace-one", symbols["_route_a_syscall38_setup"] + 9 * 4, 0xd2800020),
        ("wrong-syscall", symbols["_route_a_syscall38_svc"] - 4 * 4, 0xd28004b0),
        ("missing-x1-sentinel", symbols["_route_a_syscall38_setup"] + 10 * 4, 0xd2800001),
        ("wrong-output-slot", symbols["_route_a_syscall38_setup"] + 8 * 4, 0x910243e3),
        ("wrong-svc-immediate", symbols["_route_a_syscall38_svc"], 0xd4001021),
        ("post-clobbers-before-snapshot", symbols["_route_a_syscall38_after"], 0xd2800009),
    ):
        changed = bytearray(code)
        struct.pack_into("<I", changed, offset, word)
        try:
            audit_syscall38_code(bytes(changed), symbols)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError("owned syscall contract corruption accepted: " + name)
    return rejected


def assemble(clang, source, output, directory):
    argv = [str(clang), "--target=arm64-apple-ios27.0", "-mcpu=generic",
            "-c", str(source), "-o", str(output)]
    record = {"argv": argv, "timeout_seconds": 30, "started": time.time()}
    with (directory / "assemble.stdout").open("xb") as out, \
            (directory / "assemble.stderr").open("xb") as err:
        process = subprocess.Popen(argv, stdout=out, stderr=err, start_new_session=True)
        record["pid"] = process.pid
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
        record.update(returncode=process.returncode, reaped=process.poll() is not None,
                      finished=time.time())
        try:
            os.killpg(process.pid, 0)
            record["process_group_remaining"] = True
        except ProcessLookupError:
            record["process_group_remaining"] = False
    with (directory / "assemble.json").open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    require(record["returncode"] == 0 and not record["process_group_remaining"],
            "assembly did not finish and reap its group")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output
    require(not directory.is_symlink() and not directory.exists(), "output already exists")
    require(directory.parent.is_dir(), "output parent does not exist")
    clang = args.clang.resolve(strict=True)
    scripts = Path(__file__).resolve().parent
    source = scripts / "route_a_syscall38/entry.S"
    paths = [Path(__file__), source,
             scripts / "route_a_nontpro_xnu.py", scripts / "audit_route_a_nontpro.py",
             scripts / "route_a_userspace_init/build_static_macho.py",
             scripts / "route_a_userspace_init/verify_static_macho.py"]
    pins = {str(path.resolve()): identity(path) for path in paths}
    compiler = identity(clang)
    directory.mkdir()
    result = {"schema": "route-a-owned-syscall38-input-v1", "passed": False,
              "guest_executed": False, "actual_xnu_dispatch_verified": False,
              "amfi_trust_verified": False, "root_created": False,
              "synthetic_dyld_model_changed": False, "sources": pins,
              "compiler": compiler}
    try:
        result["assembly"] = assemble(clang, source, directory / "init.o", directory)
        obj = SelectedMachO(directory / "init.o", SYMBOLS, 1)
        symbols = {name: row["value"] for name, row in obj.symbols.items()}
        object_raw = (directory / "init.o").read_bytes()
        require(sha(object_raw) == obj.identity["sha256"] and len(object_raw) == obj.identity["size"],
                "object changed before metadata and payload comparison")
        payload, code_size = text_from_object(object_raw)
        image, build_report = build(object_raw,
                                    "org.route-a.owner.init.11e00")
        require(image[0x4000:0x4000 + len(payload)] == payload,
                "signed input payload differs from original object")
        result["code_contract"] = audit_syscall38_code(payload[:code_size], symbols)
        result["signature_verification"] = verify(image)
        result["negative_checks"] = reject_modified_inputs(image, payload[:code_size], symbols)
        with (directory / "launchd").open("xb") as stream:
            stream.write(image)
        (directory / "launchd").chmod(0o755)
        result["build"] = build_report
        require(obj.recheck(), "object changed after payload comparison")
        result["object"] = identity(directory / "init.o")
        result["executable"] = identity(directory / "launchd")
        result["source_recheck"] = {
            path: identity(path) == pin for path, pin in pins.items()
        }
        result["compiler_unchanged"] = identity(clang) == compiler
        require(all(result["source_recheck"].values()) and result["compiler_unchanged"],
                "build input changed")
        result["passed"] = True
    except Exception:
        result["error"] = traceback.format_exc()
    with (directory / "report.json").open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"passed": result["passed"], "output": str(directory),
                      "guest_executed": False, "error": result.get("error")}), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
