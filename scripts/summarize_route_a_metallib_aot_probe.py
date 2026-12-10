#!/usr/bin/env python3
"""Summarize route_a_metallib_aot_probe's JSON lines into a dated evidence file.

The evidence keeps counts, function names of every refusal, file hashes and sizes: no metallib
bytes, no SPIR-V and no host paths. A metallib's path is kept from the build component
(``26C5035r__Mac17,11``) on, with the extraction it came from named by ``--label DIR=NAME``.

``--vulkan-cold`` and ``--vulkan-warm`` take the probe's ``--vulkan`` runs on an empty and then on
the same, now warm, cache directory, and add what the runtime and the Vulkan driver spent. Each
function line of such a run carries the lowerings it caused; they are summed by outcome class and
must add up to the runtime's own total, so a warm run shows which outcomes still lower.
"""

import argparse
import collections
import hashlib
import json
import pathlib
import re
import statistics

PIPELINE_STAGES = ("Vertex", "Fragment", "Kernel")
BUILD_COMPONENT = re.compile(r"^\d\d[A-Z]\d+[a-z]?__")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def split_path(lib, labels):
    """Split at the build component, recording only an exactly labelled source directory."""
    parts = pathlib.PurePosixPath(lib).parts
    for i, part in enumerate(parts):
        if BUILD_COMPONENT.match(part):
            source_parts = parts[:i]
            if source_parts and source_parts[0] in ("/", "//"):
                source = "/" + "/".join(source_parts[1:])
            else:
                source = "/".join(source_parts)
            if source in labels:
                source_name = labels[source]
            elif source:
                # The error deliberately omits both the input and the unmatched directory.
                raise SystemExit("unmatched --label for metallib path; refusing to record a host directory")
            else:
                source_name = ""
            return source_name, "/".join(parts[i + 1:])
    raise SystemExit("metallib path has no build component")


def runtime_totals(row):
    """Require both runtime lowering counters so a warm run cannot hide fresh lowering."""
    totals = row.get("runtime")
    if not isinstance(totals, dict):
        raise SystemExit("runtime totals are missing")
    missing = [name for name in ("translations", "translations_loaded") if name not in totals]
    if missing:
        raise SystemExit("runtime totals missing " + ", ".join(missing))
    for name in ("translations", "translations_loaded"):
        if not isinstance(totals[name], int) or isinstance(totals[name], bool) or totals[name] < 0:
            raise SystemExit(f"runtime total {name} is not a non-negative integer")
    return dict(totals)


def vulkan_run(path):
    """Per stage: pipelines the runtime made and the milliseconds it took; its own totals.

    A failure's `failure_source`, not its typed `class`, decides whether it is a runtime
    refusal. This keeps runtime Unsupported, Limit and Translation errors visible.
    """
    run = {"by_stage": {}, "refused_by_runtime": collections.Counter(),
           "translations_by_class": collections.Counter()}
    with open(path) as stream:
        rows = [json.loads(line) for line in stream]
    for row in rows:
        if "runtime" in row:
            run["runtime_totals"] = runtime_totals(row)
            continue
        if "lib" in row and "parse_error" not in row:
            lowered = row.get("translations")
            if not isinstance(lowered, int) or isinstance(lowered, bool) or lowered < 0:
                raise SystemExit("vulkan function outcome has no per-function translations")
            run["translations_by_class"][row["class"]] += lowered
        if row.get("stage") not in PIPELINE_STAGES:
            continue
        if row["class"] == "ok" and "vk_ms" not in row:
            if row.get("note", "").startswith("tile pipeline"):
                raise SystemExit("vulkan tile pipeline outcome has no runtime pipeline timing")
            raise SystemExit("vulkan pipeline outcome has no runtime pipeline timing")
        if row["class"] not in ("ok", "skipped"):
            source = row.get("failure_source")
            if source not in ("translator", "runtime", "probe"):
                raise SystemExit("vulkan failure outcome has invalid failure_source")
            if source == "runtime":
                run["refused_by_runtime"][row["error"]] += 1
        if "vk_ms" in row:
            stage = run["by_stage"].setdefault(row["stage"], {"made": 0, "ms": []})
            stage["made"] += 1
            stage["ms"].append(row["vk_ms"])
    for stage in run["by_stage"].values():
        ms = stage.pop("ms")
        stage.update(ms_sum=sum(ms), ms_median=statistics.median(ms), ms_max=max(ms))
    if "runtime_totals" not in run:
        raise SystemExit("runtime totals are missing")
    if sum(run["translations_by_class"].values()) != run["runtime_totals"]["translations"]:
        raise SystemExit("per-function translations do not add up to the runtime total")
    run["refused_by_runtime"] = dict(run["refused_by_runtime"])
    run["translations_by_class"] = dict(sorted(run["translations_by_class"].items()))
    return run


def cache_sizes(directory):
    """Bytes of the lowerings and of the pipeline cache files in a runtime cache directory."""
    sizes = {"lowerings": 0, "pipeline_cache": 0}
    for path in directory.rglob("*"):
        if path.is_file() and path.name.startswith("pipelines-"):
            sizes["pipeline_cache"] += path.stat().st_size
        elif path.is_file() and path.parent != directory:
            sizes["lowerings"] += path.stat().st_size
    return sizes


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jsonl", required=True)
    ap.add_argument("--base-dir", required=True, help="directory the probe ran in")
    ap.add_argument("--profile", required=True, help="the Khronos device profile the probe read")
    ap.add_argument("--label", action="append", default=[], help="DIR=NAME")
    ap.add_argument("--meta", required=True, help="JSON object merged in as provenance")
    ap.add_argument("--vulkan-cold", help="the probe's --vulkan run on an empty cache directory")
    ap.add_argument("--vulkan-warm", help="its run again on the same directory")
    ap.add_argument("--cache-dir", help="the cache directory after both runs, for its sizes")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    labels = dict(item.split("=", 1) for item in args.label)
    base = pathlib.Path(args.base_dir)

    with open(args.jsonl) as stream:
        rows = [json.loads(line) for line in stream]
    rows = [r for r in rows if "lib" in r]
    libraries = collections.OrderedDict()
    for row in rows:
        lib = libraries.setdefault(row["lib"], {"outcomes": collections.Counter(), "refused": []})
        if "parse_error" in row:
            lib["parse_error"] = row["parse_error"]
            continue
        lib["outcomes"][f"{row['stage']}:{row['class']}"] += 1
        if row["class"] not in ("ok", "skipped"):
            lib["refused"].append({"function": row["fn"], "stage": row["stage"],
                                   "class": row["class"], "error": row["error"]})
        if row["class"] == "ok" and row["note"].startswith("tile pipeline"):
            lib.setdefault("tile_pipelines", []).append(row["fn"])

    seen = {}
    out_libs = []
    for lib, data in libraries.items():
        source, path = split_path(lib, labels)
        digest = sha256(base / lib)
        entry = {"source": source, "path": path, "sha256": digest,
                 "size": (base / lib).stat().st_size}
        if digest in seen:
            entry["duplicate_of"] = seen[digest]
        seen.setdefault(digest, f"{source}:{path}")
        if "parse_error" in data:
            entry["parse_error"] = data["parse_error"]
        entry["outcomes"] = dict(sorted(data["outcomes"].items()))
        entry["refused"] = sorted(data["refused"], key=lambda r: r["function"])
        if "tile_pipelines" in data:
            entry["tile_pipelines"] = sorted(data["tile_pipelines"])
        out_libs.append(entry)

    # Totals count each distinct library once.
    unique = {}
    for lib, data in libraries.items():
        unique.setdefault(sha256(base / lib), (lib, data))
    totals = collections.Counter()
    errors = collections.Counter()
    ms = []
    for lib, data in unique.values():
        totals.update(data["outcomes"])
        for r in data["refused"]:
            errors[r["error"]] += 1
    for row in rows:
        if row.get("stage") in PIPELINE_STAGES and row["lib"] in {v[0] for v in unique.values()}:
            ms.append(row["ms"])

    by_stage = {}
    for stage in PIPELINE_STAGES:
        by_stage[stage] = {cls: totals[f"{stage}:{cls}"]
                           for cls in sorted({k.split(":")[1] for k in totals if k.startswith(stage + ":")})}
    evidence = {
        "schema": ("route-a-macos27-metallib-aot-vulkan-evidence-v1" if args.vulkan_cold
                   else "route-a-macos27-metallib-aot-probe-evidence-v1"),
        **json.loads(args.meta),
        "profile_sha256": sha256(args.profile),
        "totals_distinct_libraries": {
            "libraries": len(unique),
            "unparsed": sum(1 for _, d in unique.values() if "parse_error" in d),
            "pipeline_functions_by_stage": by_stage,
            "not_pipeline_functions": sum(v for k, v in totals.items()
                                          if k.split(":")[0] not in PIPELINE_STAGES),
            "refusals_by_error": dict(errors.most_common()),
            "compile_ms_host": {"sum": sum(ms), "median": statistics.median(ms) if ms else 0,
                                "max": max(ms, default=0)},
        },
        "libraries": out_libs,
    }
    if args.vulkan_cold:
        evidence["vulkan"] = {"cold": vulkan_run(args.vulkan_cold), "warm": vulkan_run(args.vulkan_warm)}
        evidence["vulkan"]["warm_retranslations"] = evidence["vulkan"]["warm"]["runtime_totals"]["translations"]
        evidence["vulkan"]["warm_retranslations_of_made_pipelines"] = (
            evidence["vulkan"]["warm"]["translations_by_class"].get("ok", 0))
        if args.cache_dir:
            evidence["vulkan"]["cache_bytes"] = cache_sizes(pathlib.Path(args.cache_dir))
    pathlib.Path(args.output).write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
