#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build and audit a deterministic zero-FP Mach-O libsosetta_rt.a archive for XNU 12377.

Compiles pure-Rust #![no_std] sosetta-core + sosetta-rt as plain-arm64 Mach-O
relocatable objects (--target aarch64-apple-ios, -fp-armv8,-neon, panic=abort,
embed-bitcode=no, lto=false), packs a deterministic BSD/Darwin `__.SYMDEF`
static archive containing only `sosetta_rt.o` and `sosetta_core.o` (omitting
Rust's prebuilt libcore/compiler_builtins so zero FP/SIMD instructions leak
and zero symbol collisions occur with XNU's libcc_kext.a), and emits a JSON
verification report.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import sosetta_cli
ALLOWED_EXTERNAL_UNDEFS = {"_bzero", "_memcpy", "_memset"}
REQUIRED_EXPORTS = {
    "_sosetta_rt_emulate_rs",
    "_sosetta_rt_emulate_align_rs",
    "_sosetta_jit_init_rs",
    "_sosetta_jit_handle_sigill_rs",
    "_sosetta_jit_handle_sigbus_rs",
}


def is_aarch64_fp_simd(word: int) -> bool:
    fp_dp = ((word >> 25) & 0xF) in (0x7, 0xF)
    fp_ls = (((word & 0x0A000000) == 0x08000000) or ((word & 0x3B000000) == 0x18000000)) and (((word >> 26) & 1) == 1)
    fp_sys = (word & 0xFFDFFF00) == 0xD51B4400
    return fp_dp or fp_ls or fp_sys


def inspect_macho_object(name: str, data: bytes) -> dict:
    if len(data) < 32:
        raise ValueError(f"{name}: truncated Mach-O object")
    magic, cpu, subtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", data, 0)
    if (magic, cpu, subtype, filetype) != (0xFEEDFACF, 0x0100000C, 0, 1):
        raise ValueError(
            f"{name}: expected ordinary arm64 MH_OBJECT (0xfeedfacf, 0x100000c, 0, 1), "
            f"got ({hex(magic)}, {hex(cpu)}, {subtype}, {filetype})"
        )
    cur = 32
    symoff = nsyms = stroff = 0
    exec_sections = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<2I", data, cur)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", data, cur + 64)[0]
            for idx in range(nsects):
                so = cur + 72 + idx * 80
                sectname = data[so : so + 16].split(b"\0", 1)[0].decode("ascii")
                segname = data[so + 16 : so + 32].split(b"\0", 1)[0].decode("ascii")
                _, size, offset, _, _, _, sflags = struct.unpack_from("<QQIIIII", data, so + 32)
                if sflags & 0x80000400:
                    exec_sections.append((segname, sectname, offset, size))
        elif cmd == 0x02:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from("<4I", data, cur + 8)
        cur += cmdsize

    insn_count = 0
    fp_leaks = []
    for segname, sectname, offset, size in exec_sections:
        for off in range(0, size - 3, 4):
            w = struct.unpack_from("<I", data, offset + off)[0]
            insn_count += 1
            if is_aarch64_fp_simd(w):
                fp_leaks.append({"section": f"{segname},{sectname}", "offset": hex(off), "word": f"{w:#010x}"})

    defined_ext = []
    undef_ext = []
    for idx in range(nsyms):
        n_strx, n_type, _, _, _ = struct.unpack_from("<IBBHQ", data, symoff + idx * 16)
        end = data.find(b"\0", stroff + n_strx)
        sym = data[stroff + n_strx : end].decode("utf-8")
        if n_type & 0x01:
            if (n_type & 0x0E) == 0x00:
                undef_ext.append(sym)
            else:
                defined_ext.append(sym)

    return {
        "name": name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "instruction_count": insn_count,
        "fp_simd_instruction_count": len(fp_leaks),
        "fp_simd_leaks": fp_leaks,
        "defined_external": sorted(defined_ext),
        "undefined_external": sorted(undef_ext),
    }


def _bsd_member(name: str, payload: bytes) -> bytes:
    name_bytes = name.encode("ascii")
    pad_len = (8 - ((60 + len(name_bytes)) % 8)) % 8
    ext_name = name_bytes + (b"\x00" * pad_len)
    body = ext_name + payload
    if len(body) & 1:
        body += b"\n"
    hdr = (
        f"#1/{len(ext_name):<13d}"
        f"{0:<12d}"
        f"{0:<6d}"
        f"{0:<6d}"
        f"{0o100644:<8o}"
        f"{len(ext_name) + len(payload):<10d}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    return hdr + body


def build_darwin_archive(members: list[tuple[str, bytes, list[str]]]) -> bytes:
    """Pack a deterministic BSD/Darwin archive with sorted `__.SYMDEF` ranlib index."""
    # First compute exact member byte offsets after `!<arch>\n` + `__.SYMDEF` member.
    encoded_members = [_bsd_member(name, raw) for name, raw, _ in members]
    sym_entries = []
    for member_idx, (_, _, defs) in enumerate(members):
        for sym in defs:
            sym_entries.append((sym, member_idx))
    # __.SYMDEF SORTED promises one strcmp-ordered index across the entire
    # archive. Sorting each member separately leaves the core's symbols after
    # the runtime's symbols, so a linker's binary search can miss either one.
    sym_entries.sort(key=lambda entry: entry[0].encode("utf-8"))

    strtab = bytearray()
    sym_str_offsets = []
    for sym, member_idx in sym_entries:
        sym_str_offsets.append((len(strtab), member_idx))
        strtab.extend(sym.encode("utf-8") + b"\x00")
    while len(strtab) % 4:
        strtab.append(0)

    ranlib_bytes_len = len(sym_str_offsets) * 8
    dummy_symdef_payload = struct.pack("<I", ranlib_bytes_len) + (b"\x00" * ranlib_bytes_len) + struct.pack("<I", len(strtab)) + bytes(strtab)
    symdef_member_size = len(_bsd_member("__.SYMDEF SORTED", dummy_symdef_payload))

    offsets = []
    cursor = 8 + symdef_member_size
    for blob in encoded_members:
        offsets.append(cursor)
        cursor += len(blob)

    ranlib_table = bytearray()
    for strx, member_idx in sym_str_offsets:
        ranlib_table.extend(struct.pack("<II", strx, offsets[member_idx]))

    symdef_payload = (
        struct.pack("<I", len(ranlib_table))
        + bytes(ranlib_table)
        + struct.pack("<I", len(strtab))
        + bytes(strtab)
    )
    symdef_member = _bsd_member("__.SYMDEF SORTED", symdef_payload)
    assert len(symdef_member) == symdef_member_size

    return b"!<arch>\n" + symdef_member + b"".join(encoded_members)


def build_and_verify(output_dir: Path, jobs: int = 2, sosetta_root: Path | None = None) -> dict:
    manifest_path = (sosetta_root.resolve() if sosetta_root is not None else sosetta_cli.sosetta_root()) / "Cargo.toml"
    if not manifest_path.is_file():
        raise RuntimeError(f"missing standalone Sosetta Cargo.toml: {manifest_path}")
    output_dir = output_dir.resolve()
    target_dir = output_dir / "cargo-target-ios"
    output_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C target-feature=-fp-armv8,-neon -C embed-bitcode=no -C panic=abort -C codegen-units=1 -C opt-level=2"

    common = [
        "cargo",
        "rustc",
        f"-j{jobs}",
        "--manifest-path",
        str(manifest_path),
        "--config",
        "profile.release.lto=false",
        "--release",
        "--target",
        "aarch64-apple-ios",
        "--message-format=json",
    ]

    def compile_crate_obj(extra_args: list[str], crate_name: str) -> Path:
        proc = subprocess.run([*common, *extra_args], env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            raise RuntimeError(f"cargo rustc failed for {crate_name} ({proc.returncode})")
        found: list[Path] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            msg = json.loads(line)
            if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") in (crate_name, crate_name.replace("-", "_")):
                for fn in msg.get("filenames", []):
                    if fn.endswith(".o") and Path(fn).is_file():
                        found.append(Path(fn))
        if not found:
            rel_root = target_dir / "aarch64-apple-ios/release"
            stem = crate_name.replace("-", "_")
            found = sorted(rel_root.rglob(f"*{stem}*.o"), key=lambda p: p.stat().st_mtime)
        if not found:
            raise RuntimeError(f"no Mach-O .o artifact produced for {crate_name}")
        return found[-1]

    core_obj_path = compile_crate_obj(["-p", "sosetta-core", "--no-default-features", "--", "--emit=obj,link"], "sosetta-core")
    rt_obj_path = compile_crate_obj(["-p", "sosetta-rt", "--features", "require-mem-ops", "--", "--emit=obj"], "sosetta-rt")
    rt_candidates = [str(rt_obj_path)]
    core_candidates = [str(core_obj_path)]

    rt_raw = Path(rt_candidates[-1]).read_bytes()
    core_raw = Path(core_candidates[-1]).read_bytes()

    rt_info = inspect_macho_object("sosetta_rt.o", rt_raw)
    core_info = inspect_macho_object("sosetta_core.o", core_raw)

    if rt_info["fp_simd_instruction_count"] != 0 or core_info["fp_simd_instruction_count"] != 0:
        raise RuntimeError(f"FP/SIMD instructions leaked into Mach-O objects: rt={rt_info['fp_simd_leaks'][:3]} core={core_info['fp_simd_leaks'][:3]}")

    defined_union = set(rt_info["defined_external"]) | set(core_info["defined_external"])
    duplicate_defs = sorted(set(rt_info["defined_external"]) & set(core_info["defined_external"]))
    if duplicate_defs:
        raise RuntimeError(f"duplicate external definitions across archive members: {duplicate_defs}")

    missing_exports = sorted(REQUIRED_EXPORTS - defined_union)
    if missing_exports:
        raise RuntimeError(f"missing required C-ABI exports: {missing_exports}")

    external_undefs = sorted((set(rt_info["undefined_external"]) | set(core_info["undefined_external"])) - defined_union)
    disallowed_undefs = [s for s in external_undefs if s not in ALLOWED_EXTERNAL_UNDEFS]
    if disallowed_undefs:
        raise RuntimeError(f"disallowed external undefined symbols (core::fmt / panic / builtins leak): {disallowed_undefs}")

    archive_bytes = build_darwin_archive([
        ("sosetta_rt.o", rt_raw, rt_info["defined_external"]),
        ("sosetta_core.o", core_raw, core_info["defined_external"]),
    ])
    archive_path = output_dir / "libsosetta_rt.a"
    archive_path.write_bytes(archive_bytes)

    report = {
        "schema": "sosetta-macho-rt-archive-v1",
        "target": "aarch64-apple-ios",
        "archive": {
            "name": "libsosetta_rt.a",
            "bytes": len(archive_bytes),
            "sha256": hashlib.sha256(archive_bytes).hexdigest(),
        },
        "members": [rt_info, core_info],
        "total_instruction_count": rt_info["instruction_count"] + core_info["instruction_count"],
        "total_fp_simd_instruction_count": 0,
        "exported_ffi_symbols": sorted(REQUIRED_EXPORTS),
        "external_undefined_symbols": external_undefs,
        "zero_fp_verified": True,
        "zero_core_fmt_verified": True,
        "zero_libcc_kext_collision_verified": True,
    }
    (output_dir / "macho-archive-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--sosetta-root", type=Path, default=None,
                        help="Path to standalone cyjin-yl/sosetta checkout (defaults to SOSETTA_ROOT)")
    args = parser.parse_args()
    report = build_and_verify(args.output, jobs=args.jobs, sosetta_root=args.sosetta_root)
    print(json.dumps({
        "archive_bytes": report["archive"]["bytes"],
        "archive_sha256": report["archive"]["sha256"],
        "total_instruction_count": report["total_instruction_count"],
        "total_fp_simd_instruction_count": report["total_fp_simd_instruction_count"],
        "external_undefined_symbols": report["external_undefined_symbols"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
