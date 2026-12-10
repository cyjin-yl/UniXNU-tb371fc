#!/usr/bin/env python3
"""Compile macOS system metallibs straight from AIR to Adreno IR3, with no SPIR-V and no Turnip.

The frontend is NativeMetal's ``cpp/air-to-nir`` at a fixed commit, with
``route_a_air_direct_probe/nativemetal-a650.patch`` adding the A650 (a6xx gen3) target. It links
Mesa's compiler libraries from an existing Mesa build. ``route_a_air_direct_probe/probe.cpp``
compiles every vertex, fragment and kernel entry of each metallib in a child process of its own:
Mesa's ir3 calls ``exit()`` on a compute shader whose waves cannot all be resident, and one such
function must not end the run.

The evidence keeps counts, the names and reasons of every refusal, file hashes and sizes: no
metallib bytes, no IR3 and no host paths. A metallib is named by its path below the system root.
"""

import argparse
import collections
import concurrent.futures
import hashlib
import json
import pathlib
import shutil
import statistics
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
PROBE_DIR = HERE / "route_a_air_direct_probe"
NATIVEMETAL_COMMIT = "e6fc48081f8ccf01c17d11fe4aabb98128549158"
MESA_VERSION = "26.3.1"
CHIPS = {"a650": "0x06050002", "a740": "0x43050a01"}
FRONTEND_SOURCES = ("mtlb_parser", "bitcode_reader", "air_metadata", "air_to_nir", "ir3_pipeline",
                    "air_to_nir_cabi", "air_cache")
MESA_LIBRARIES = (
    "src/freedreno/ir3/libfreedreno_ir3.a", "src/freedreno/isa/libir3encode.a",
    "src/freedreno/isa/libir3decode.a", "src/freedreno/common/libfreedreno_common.a",
    "src/compiler/nir/libnir.a", "src/compiler/isaspec/libisaspec.a", "src/compiler/libcompiler.a",
    "src/util/libmesa_util.a", "src/c11/impl/libmesa_util_c11.a", "src/util/libmesa_util_simd.a",
    "src/util/blake3/libblake3.a",
)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(repository, *args):
    return subprocess.run(["git", "-C", str(repository), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def build(nativemetal, mesa_src, mesa_build, work):
    if git(nativemetal, "rev-parse", "HEAD") != NATIVEMETAL_COMMIT:
        raise SystemExit(f"NativeMetal checkout is not at {NATIVEMETAL_COMMIT}")
    version = (mesa_src / "VERSION").read_text().strip()
    if version != MESA_VERSION:
        raise SystemExit(f"Mesa source is {version}, expected {MESA_VERSION}")
    frontend = work / "air-to-nir"
    shutil.copytree(nativemetal / "cpp/air-to-nir", frontend)
    patch = PROBE_DIR / "nativemetal-a650.patch"
    subprocess.run(["patch", "-s", "-p3", "-d", str(frontend), "-i", str(patch)], check=True)
    flags = ["g++", "-std=c++20", "-O2", "-DNM_AIR_HAS_MESA=1", "-DNDEBUG",
             "-DUTIL_ARCH_LITTLE_ENDIAN=1", "-DUTIL_ARCH_BIG_ENDIAN=0", "-DHAVE_PTHREAD=1",
             "-DHAVE_TIMESPEC_GET=1", "-DHAVE_STRUCT_TIMESPEC=1",
             "-I", str(frontend / "include"), "-I", str(frontend / "src")]
    for sub in ("include", "src", "src/compiler", "src/compiler/nir", "src/freedreno",
                "src/freedreno/common", "src/freedreno/ir3"):
        flags += ["-isystem", str(mesa_src / sub)]
    for sub in ("src", "src/compiler", "src/compiler/nir", "src/freedreno/ir3", "src/freedreno/isa"):
        flags += ["-isystem", str(mesa_build / sub)]

    def compile_one(name):
        obj = work / f"{name}.o"
        subprocess.run(flags + ["-c", str(frontend / "src" / f"{name}.cpp"), "-o", str(obj)], check=True)
        return obj

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        objects = list(pool.map(compile_one, FRONTEND_SOURCES))
    probe = work / "probe"
    libraries = [str(mesa_build / lib) for lib in MESA_LIBRARIES]
    subprocess.run(flags + [str(PROBE_DIR / "probe.cpp"), *map(str, objects), "-Wl,--start-group",
                            *libraries, "-Wl,--end-group", "-lpthread", "-lm", "-ldl", "-lz",
                            "-o", str(probe)], check=True)
    return probe


def run(probe, metallib, chip):
    out = subprocess.run([str(probe), str(metallib), CHIPS[chip]], check=True, capture_output=True,
                         text=True).stdout
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def summarize(rows):
    if rows and "list_status" in rows[0]:
        return {"list_status": rows[0]["list_status"]}
    counts = collections.Counter(row["result"] for row in rows)
    passed = [row for row in rows if row["result"] == "pass"]
    refusals = collections.Counter(
        (row["stage"], row.get("status"), row.get("error") or f"process exit {row.get('exit')}")
        for row in rows if row["result"] != "pass")
    return {
        "entries": len(rows),
        "passed": counts["pass"],
        "passed_with_zero_function_constants": sum(1 for row in passed if row["synthetic_fc"]),
        "rejected": counts["reject"],
        "process_exits": counts["process_exit"],
        "ir3_bytes": sum(row["ir3_bytes"] for row in passed),
        "refusals": [
            {"stage": stage, "status": status, "reason": reason, "count": count,
             "functions": sorted(row["name"] for row in rows
                                 if row["result"] != "pass" and row["stage"] == stage
                                 and row.get("status") == status
                                 and (row.get("error") or f"process exit {row.get('exit')}") == reason)}
            for (stage, status, reason), count in sorted(refusals.items(), key=lambda item: -item[1])
        ],
        "compile_ms": [row["ms"] for row in passed],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nativemetal", type=pathlib.Path, required=True)
    parser.add_argument("--mesa-src", type=pathlib.Path, required=True)
    parser.add_argument("--mesa-build", type=pathlib.Path, required=True)
    parser.add_argument("--system-root", type=pathlib.Path, required=True,
                        help="the extracted macOS root the metallibs are read from")
    parser.add_argument("--build-component", required=True, help="e.g. 26C5035r__Mac17,11")
    parser.add_argument("--metallib", action="append", required=True,
                        help="path below the system root; repeat for each library")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as name:
        probe = build(args.nativemetal, args.mesa_src, args.mesa_build, pathlib.Path(name))
        libraries = []
        totals = {chip: collections.Counter() for chip in CHIPS}
        times = []
        for relative in dict.fromkeys(args.metallib):
            path = args.system_root / relative
            entry = {"path": relative, "sha256": sha256(path), "bytes": path.stat().st_size}
            for chip in CHIPS:
                result = summarize(run(probe, path, chip))
                if chip == "a650":
                    times += result.get("compile_ms", [])
                result.pop("compile_ms", None)
                for key in ("entries", "passed", "rejected", "process_exits", "ir3_bytes"):
                    totals[chip][key] += result.get(key, 0)
                entry[chip] = result
            libraries.append(entry)

    times.sort()
    evidence = {
        "schema": "route-a-macos27-metallib-air-direct-v1",
        "build": args.build_component,
        "frontend": {"repository": "https://github.com/UniXNU/NativeMetal", "commit": NATIVEMETAL_COMMIT,
                     "path": "cpp/air-to-nir", "license": "MIT (Cargo workspace license and SPDX headers)",
                     "patch": "scripts/route_a_air_direct_probe/nativemetal-a650.patch",
                     "patch_sha256": sha256(PROBE_DIR / "nativemetal-a650.patch")},
        "mesa": {"version": MESA_VERSION, "libraries": list(MESA_LIBRARIES)},
        "probe": {"source": "scripts/route_a_air_direct_probe/probe.cpp",
                  "source_sha256": sha256(PROBE_DIR / "probe.cpp"),
                  "request_flags": ["ALLOW_FP16", "BINDLESS", "SINGLE_SAMPLE"],
                  "function_constants": "none first; 64 zero uint constants only when a required one is missing"},
        "chips": CHIPS,
        "totals": {chip: dict(counter) for chip, counter in totals.items()},
        "a650_compile_ms_per_passed_function": {
            "count": len(times), "median": statistics.median(times) if times else None,
            "max": times[-1] if times else None, "sum_s": round(sum(times) / 1000, 2),
            "note": "wall time per child process, fork included, on the build host",
        },
        "libraries": libraries,
    }
    args.output.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
