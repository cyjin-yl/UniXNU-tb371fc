#!/usr/bin/env python3
"""Build a static ordinary-arm64 Linux/Android EL0 probe; never access ADB."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

def function_from_patch(patch, name, kind):
    added = "\n".join(line[1:] for line in patch.splitlines()
                      if line.startswith("+") and not line.startswith("+++"))
    signature = "static " + kind + "\n" + name + "("
    if added.count(signature) != 1:
        raise ValueError("ambiguous production function: " + name)
    start = added.index(signature)
    cursor = added.index("{", start) + 1
    depth = 1
    while depth:
        if cursor >= len(added):
            raise ValueError("truncated production function: " + name)
        depth += (added[cursor] == "{") - (added[cursor] == "}")
        cursor += 1
    return added[start:cursor]

def identity(path):
    p = Path(path)
    raw = p.read_bytes()
    return {"path": str(p.resolve()), "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw)}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--cc", default="aarch64-linux-gnu-gcc")
    args = ap.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    patch = ROOT / "patches/route-a-pacga-svc-12377.patch"
    code = patch.read_text()
    handler = "\n\n".join(function_from_patch(code, n, t) for n, t in (
        ("route_a_pacga_register", "uint64_t"), ("route_a_pacga_svc", "bool")))
    (output / "handler.inc").write_text(handler + "\n")
    runtime = ROOT / "scripts/arm64_lowering/runtime"
    inputs = [HERE / "entry.S", HERE / "probe.c", Path(__file__), patch,
              runtime / "pacga_qarma5.h", runtime / "route_a_pacga_abi.h",
              output / "handler.inc"]
    compiler = shutil.which(args.cc)
    if not compiler:
        raise ValueError("cross compiler not found: " + args.cc)
    argv = [compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-pie", "-no-pie", "-nostdlib", "-static",
            "-march=armv8-a", "-mbranch-protection=none", "-ffixed-x18",
            "-Wl,--build-id=none", "-Wl,-z,noexecstack",
            "-I" + str(runtime), "-I" + str(output),
            str(HERE / "probe.c"), str(HERE / "entry.S"),
            "-o", str(output / "route-a-android-el0")]
    before = [identity(p) for p in inputs]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    (output / "compiler.stdout").write_text(result.stdout)
    (output / "compiler.stderr").write_text(result.stderr)
    after = [identity(p) for p in inputs]
    report = {"schema": "route-a-android-el0-build-v1", "argv": argv,
              "compiler": identity(compiler),
              "compiler_version": subprocess.check_output(
                  [compiler, "--version"], text=True).splitlines()[0],
              "inputs": before, "inputs_unchanged": before == after,
              "returncode": result.returncode, "device_accessed": False}
    if result.returncode == 0:
        report["binary"] = identity(output / "route-a-android-el0")
    (output / "build.json").write_text(json.dumps(report, indent=2) + "\n")
    if result.returncode or before != after:
        raise SystemExit(result.returncode or 1)
    print(json.dumps(report["binary"], indent=2))

if __name__ == "__main__":
    main()
