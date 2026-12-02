#!/usr/bin/env python3
"""Stage a resumable batch of supported standalone arm64e Mach-O files.

This calls the existing strict single-file converter, optionally followed by
Sosetta. It neither extracts IPSWs nor converts shared caches, installs trust
entries, or establishes runtime boot.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

from arm64_lowering.dependency_identity import file_identity, package_identity, python_identity
from arm64_lowering.macho import UnsupportedMachO, parse_macho
from arm64_lowering.pipeline import audit_userland, rewrite_userland, verify_code_pages
from route_a import ROOT, add_trust_entry, staged_new_outputs, target_record

SCHEMA = "route-a-standalone-batch-v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def write_json(path, value):
    # A killed writer may leave a private temporary directory, but never a
    # truncated success/job marker. Linking a complete file cannot replace one.
    with tempfile.TemporaryDirectory(prefix=".batch-json-", dir=path.parent) as temporary:
        staged = Path(temporary) / "record"
        with staged.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.link(staged, path, follow_symlinks=False)


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"duplicate JSON key: {key}")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def fields(value, allowed, label):
    require(isinstance(value, dict), f"{label} must be an object")
    require(not set(value) - set(allowed), f"unknown {label} fields: {sorted(set(value) - set(allowed))}")


def load_plan(manifest):
    manifest = manifest.resolve(strict=True)
    spec = read_json(manifest)
    fields(spec, ("schema", "profile", "build_manifest", "apple_trust_caches", "options", "inputs"), "manifest")
    require(spec.get("schema") == SCHEMA, f"manifest schema must be {SCHEMA}")
    require(spec.get("profile") in ("ipados27", "macos27"), "unknown target profile")

    def source(value):
        require(isinstance(value, str) and value, "input paths must be nonempty strings")
        path = (manifest.parent / value).resolve(strict=True)
        require(path.is_file(), f"input is not a regular file: {path}")
        return path

    options = dict(spec.get("options", {}))
    fields(options, ("pacga_policy", "pacga_kernel", "platform_identifier", "hardened_runtime",
                     "sosetta_target", "sosetta_retained"), "options")
    from arm64_lowering.pacga import POLICIES
    options.setdefault("pacga_policy", "reject")
    require(options["pacga_policy"] in POLICIES, "unsupported PACGA policy")
    platform = options.get("platform_identifier")
    require(platform is None or type(platform) is int and 0 <= platform <= 255,
            "platform_identifier must be a byte")
    require(options.get("hardened_runtime") is None or type(options["hardened_runtime"]) is bool,
            "hardened_runtime must be boolean")
    if "sosetta_target" in options:
        import sosetta_cli
        require(isinstance(options["sosetta_target"], str) and options["sosetta_target"],
                "sosetta_target must name a target")
        sosetta_cli.load(options["sosetta_target"])
        options.setdefault("sosetta_retained", "report")
        require(options["sosetta_retained"] in ("report", "reject"),
                "unsupported Sosetta retained-instruction policy")
    else:
        require("sosetta_retained" not in options, "sosetta_retained needs sosetta_target")
    if "pacga_kernel" in options:
        options["pacga_kernel"] = source(options["pacga_kernel"])
    cache_names = spec.get("apple_trust_caches", [])
    require(isinstance(cache_names, list), "apple_trust_caches must be an array")
    caches = [source(name) for name in cache_names]
    build = source(spec["build_manifest"]) if "build_manifest" in spec else None
    require(isinstance(spec.get("inputs"), list) and spec["inputs"], "inputs must be a nonempty array")
    items, names, identities = [], set(), set()
    for item in spec["inputs"]:
        fields(item, ("name", "path"), "input")
        name = item.get("name")
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", name),
                "input name must be a simple unique filename")
        require(name != "job.json" and not re.fullmatch(r"summary-[0-9]+\.json", name),
                "input name conflicts with batch metadata")
        path = source(item.get("path"))
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        require(name not in names and identity not in identities, "duplicate input name or file")
        names.add(name)
        identities.add(identity)
        items.append(dict(name=name, path=path))
    inputs = {manifest, *(item["path"] for item in items), *caches}
    inputs.update(path for path in (build, options.get("pacga_kernel")) if path is not None)
    return dict(manifest=manifest, profile=spec["profile"], build=build, caches=caches,
                options=options, items=items, inputs=sorted(inputs))


def execution_identity(options):
    """Reuse decoder binding and also bind the wrapper, parser and package bytes."""
    from arm64_lowering.proof import rules_manifest
    rules = rules_manifest(pacga_policy=options["pacga_policy"], pacga_kernel=options.get("pacga_kernel"))
    paths = [ROOT / "scripts/route_a.py", Path(__file__), ROOT / "configs/route-a-targets.json",
             ROOT / "requirements-route-a.txt"]
    for folder in (ROOT / "scripts/arm64_lowering", ROOT / "scripts/route_a_zeta"):
        paths.extend(p for p in folder.rglob("*") if p.suffix in (".py", ".h", ".S"))
    if "sosetta_target" in options:
        import sosetta_cli
        paths.append(Path(sosetta_cli.__file__).resolve())
        rules["sosetta_target"] = sosetta_cli.load(options["sosetta_target"]).summary
        rules["sosetta_cli"] = sosetta_cli.binding()
    rules["standalone_sources"] = {str(p.relative_to(ROOT)): file_identity(p) for p in sorted(set(paths))}
    rules["python"] = python_identity()
    rules["packages"] = {name: package_identity(name) for name in ("capstone", "numpy")}
    return rules


def binding(plan):
    return dict(schema=SCHEMA, manifest=str(plan["manifest"]),
                inputs={str(path): file_identity(path) for path in plan["inputs"]},
                target=target_record(plan["profile"], plan["build"]),
                options={k: str(v) if isinstance(v, Path) else v for k, v in plan["options"].items()},
                execution=execution_identity(plan["options"]), plain_pointer_abi=True)


@contextmanager
def locked_work(work, resume):
    require(not work.is_symlink(), "work directory must not be a symlink")
    if resume:
        require(work.is_dir(), "--resume needs an existing work directory")
    else:
        work.mkdir()
    lock = work / ".batch.lock"
    require(not lock.is_symlink(), "work lock must not be a symlink")
    with lock.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another batch process owns this work directory") from error
        yield


def new_numbered(parent, prefix, *, directory=False):
    for index in range(1, 1_000_000):
        path = parent / f"{prefix}-{index:06d}{'' if directory else '.json'}"
        if path.exists() or path.is_symlink():
            continue
        if directory:
            path.mkdir()
        return path
    raise ValueError("too many retained attempts")


def regular(path):
    require(path.is_file() and not path.is_symlink(), f"missing or symlinked batch artifact: {path}")
    return path


def result_summary(name, report, *, reused=False):
    summary = dict(name=name, status="staged", reused=reused,
                instruction_edits=report["instruction_edits"], cdhash=report["cdhash"],
                output_sha256=report["output_sha256"],
                retained_isa_requirements=report.get("retained_isa_requirements", []),
                native_execution_verified=False, target_isa_audited=report["target_isa_audited"],
                os_boot_verified=False,
                runtime_requirements=report["runtime_requirements"],
                owner_trust_entry_ready=report["owner_trust_entry_ready"],
                exclusive_edit_admission=report["code_proof"]["exclusive_edit_admission"])
    if "sosetta" in report:
        section = report["sosetta"]
        summary["sosetta"] = dict(
            target=section["target"], native_on_target=section["native_on_target"],
            unproven_words_not_audited=section["unproven_words_not_audited"],
            lowered_by_rule=section["lowered"]["by_rule"],
            island_addresses=[entry["va"] for entry in section["lowered"]["islands"]],
            retained=[{key: group[key] for key in ("feature", "sites", "instructions", "reasons")}
                      for group in section["retained"]],
            exclusive_state=section["exclusive_state"], physical_execution_verified=False)
    return summary


def rewrite_selected(data, options):
    """Keep the ordinary converter as the default and the first Sosetta stage."""
    options = dict(options)
    selected = options.pop("sosetta_target", None)
    retained = options.pop("sosetta_retained", "report")
    if options.get("pacga_kernel") is not None:
        options["pacga_kernel"] = Path(options["pacga_kernel"])
    if selected is None:
        return rewrite_userland(data, plain_pointers=True, **options)
    import sosetta_cli
    try:
        return sosetta_cli.translate(data, target=selected, retained=retained, **options)
    except sosetta_cli.TranslationError as error:
        raise ValueError(str(error)) from error


def sosetta_domain_admission(results):
    """Do not combine an escaped reservation, an island, and a store-exclusive that may consume it.

    The per-image guard cannot see a separately converted image. A reservation
    that leaves one image's proven edges is only harmful where some
    store-exclusive can consume it, and Sosetta reports whether every
    store-exclusive of an image is closed: reachable only from its own
    load-exclusive, with no entry and no call return on the way
    (islands::consumer_closure). An escape therefore blocks a batch containing
    islands only while a supplied image has an open store-exclusive. A report
    without that result, as --legacy-v1 writes it, counts as open, which is the
    reference rule. Equal-width-only batches retain their existing behavior;
    omitted images are never qualified.
    """
    islands, escapes, open_owners = [], [], []
    for row in results:
        if row["status"] != "staged":
            continue
        section = row["sosetta"]
        state = section["exclusive_state"]
        islands.extend(dict(owner=row["name"], va=address) for address in section["island_addresses"])
        escapes.extend(dict(escape, owner=row["name"]) for escape in state["escapes"])
        if state.get("store_exclusives_closed") is not True:
            open_owners.append(dict(owner=row["name"], closure_reported="store_exclusives_closed" in state,
                                    open_store_exclusives=state.get("open_store_exclusives", [])))
    blocked = [dict(escape, reason="conversion-domain introduces islands; " + escape["reason"])
               for escape in escapes] if islands and open_owners else []
    return dict(scope="supplied-images-without-inter-image-exclusive-assumptions",
                admitted=not blocked, introduced_islands=islands, live_state_escapes=escapes,
                open_store_exclusive_owners=open_owners,
                blocked=blocked, omitted_external_owners_qualified=False,
                inter_image_entry_state_proven=False)


def item_binding(item, expected):
    return dict(name=item["name"], path=str(item["path"]), **expected["inputs"][str(item["path"])])


def reuse(item_dir, key, item, expected):
    receipt = read_json(regular(item_dir / "success.json"))
    require(receipt.get("binding_sha256") == key, "completed item belongs to a different job")
    owner = item_binding(item, expected)
    require(receipt.get("item") == owner, "completed artifact belongs to a different input item")
    attempt = receipt.get("attempt", "")
    require(isinstance(attempt, str) and re.fullmatch(r"attempt-[0-9]{6}", attempt), "invalid attempt path")
    directory = item_dir / attempt
    require(directory.is_dir() and not directory.is_symlink(), "missing or symlinked completed attempt")
    artifacts = ("audit.json", "rewrite.json", "output.arm64")
    require(set(receipt.get("artifacts", {})) == set(artifacts), "incomplete success receipt")
    for name in artifacts:
        require(file_identity(regular(directory / name)) == receipt["artifacts"][name],
                f"completed artifact changed: {name}")
    report = read_json(directory / "rewrite.json")
    require(report.get("batch_binding_sha256") == key, "rewrite report belongs to a different job")
    require(report.get("batch_item") == owner
            and report.get("input_sha256") == owner["sha256"]
            and report.get("input_bytes") == owner["bytes"], "rewrite report input identity differs")
    audit = read_json(directory / "audit.json")
    require(audit.get("input_sha256") == owner["sha256"] and audit.get("input_bytes") == owner["bytes"],
            "audit input identity differs")
    uses_sosetta = "sosetta_target" in expected["options"]
    require(report.get("os_boot_verified") is False and report.get("target_isa_audited") is uses_sosetta,
            "invalid runtime qualification in staged report")
    data = (directory / "output.arm64").read_bytes()
    image = parse_macho(data)
    require(image.subtype_raw == 0 and not image.blockers, "completed output has invalid architecture/geometry")
    verified = verify_code_pages(data, image.code_signature)
    require(verified == report["independent_signature"] and digest(data) == report["output_sha256"],
            "completed output disagrees with its report")
    if uses_sosetta:
        original = item["path"].read_bytes()
        require(dict(bytes=len(original), sha256=digest(original)) == expected["inputs"][str(item["path"])],
                "input changed before Sosetta verification")
        recomputed, evidence = rewrite_selected(original, expected["options"])
        require(data == recomputed, "completed output differs from recomputed Sosetta translation")
        # Recomputing the complete core report rechecks the original CFG,
        # PACGA admission, signatures, island ownership and retained sites.
        require(canonical({key: report.get(key) for key in evidence}) == canonical(evidence),
                "completed report differs from recomputed Sosetta proof")
    return report


def convert(item, plan, work, expected, key, resume):
    item_dir = work / item["name"]
    if item_dir.exists() or item_dir.is_symlink():
        require(item_dir.is_dir() and not item_dir.is_symlink(), "item directory is not an ordinary directory")
    else:
        item_dir.mkdir()
    if (item_dir / "success.json").exists() or (item_dir / "success.json").is_symlink():
        require(resume, "completed item requires --resume")
        return result_summary(item["name"], reuse(item_dir, key, item, expected), reused=True)
    attempt = new_numbered(item_dir, "attempt", directory=True)
    try:
        data = item["path"].read_bytes()
        require(dict(bytes=len(data), sha256=digest(data)) == expected["inputs"][str(item["path"])],
                "input changed before conversion")
        try:
            audit = audit_userland(data)
        except UnsupportedMachO as error:
            audit = dict(schema="route-a-userland-audit-v1", format=error.format,
                         input_sha256=digest(data), input_bytes=len(data), blockers=[str(error)],
                         preflight_status="blocked", scan_is_code_proof=False, os_boot_verified=False)
        audit["target"] = expected["target"]
        write_json(attempt / "audit.json", audit)
        # The candidate scan is not a CFG proof. The existing rewriter decides
        # admission, including an explicitly selected, kernel-bound PACGA ABI.
        output, report = rewrite_selected(data, plan["options"])
        add_trust_entry(report, plan["caches"])
        report.update(target=expected["target"], input_name=item["path"].name,
                      output_name="output.arm64", batch_binding_sha256=key,
                      batch_item=item_binding(item, expected))
        # Only this image and its shared runtime/trust inputs need re-reading
        # here. Full input/source/package binding is checked once at each end.
        used = [item["path"], *plan["caches"]]
        if plan["options"].get("pacga_kernel"):
            used.append(plan["options"]["pacga_kernel"])
        for path in used:
            require(file_identity(path) == expected["inputs"][str(path)], "input changed during conversion")
        with staged_new_outputs(attempt / "output.arm64", attempt / "rewrite.json") as (binary, metadata):
            binary.write_bytes(output)
            metadata.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        artifacts = {name: file_identity(attempt / name) for name in ("audit.json", "rewrite.json", "output.arm64")}
        write_json(item_dir / "success.json", dict(binding_sha256=key, item=item_binding(item, expected),
                                                  attempt=attempt.name, artifacts=artifacts))
        return result_summary(item["name"], report)
    except (OSError, ValueError, struct.error, ImportError, KeyError, IndexError) as error:
        failed = dict(name=item["name"], status="failed", attempt=attempt.name,
                      error_type=type(error).__name__, error=str(error), os_boot_verified=False)
        write_json(attempt / "failure.json", failed)
        return failed


def run_batch(manifest, work, *, plain_pointer_abi=False, resume=False):
    require(plain_pointer_abi, "ordinary-pointer ABI must be explicitly selected")
    plan = load_plan(Path(manifest))
    work = Path(work).absolute()
    resolved = work.resolve()
    require(not any(path == resolved or resolved in path.parents for path in plan["inputs"]),
            "work directory must be separate from every input")
    from route_a_zeta import zeta_llvm_oracle as llvm
    with llvm.session(), locked_work(work, resume):
        expected = binding(plan)
        key = digest(canonical(expected))
        if resume:
            require(read_json(regular(work / "job.json")) == expected,
                    "job inputs, manifest, parameters, source or dependencies differ; use a new work directory")
        else:
            write_json(work / "job.json", expected)
        # Validate every existing completion before producing anything new. A
        # damaged cached result is an error, never permission to overwrite it.
        if resume:
            for item in plan["items"]:
                path = work / item["name"] / "success.json"
                if path.exists() or path.is_symlink():
                    reuse(path.parent, key, item, expected)
        results = [convert(item, plan, work, expected, key, resume) for item in plan["items"]]
        require(binding(plan) == expected, "job inputs or execution identity changed before summary")
        from arm64_lowering import pacga
        domain = pacga.exclusive_domain_admission(
            ((row["name"], row["exclusive_edit_admission"]) for row in results if row["status"] == "staged"),
            selected=plan["options"]["pacga_policy"])
        sosetta_domain = (sosetta_domain_admission(results)
                          if "sosetta_target" in plan["options"] else None)
        admitted = domain["admitted"] and (sosetta_domain is None or sosetta_domain["admitted"])
        complete = all(row["status"] == "staged" for row in results)
        summary = dict(schema=SCHEMA, binding_sha256=key, items=results,
                       staged=sum(row["status"] == "staged" for row in results),
                       failed=sum(row["status"] == "failed" for row in results),
                       reused=sum(row.get("reused", False) for row in results),
                       complete=complete and admitted, supplied_inputs_complete=complete,
                       supplied_domain_qualified=complete and admitted,
                       exclusive_domain_admission=domain, omitted_external_owners_qualified=False,
                       whole_process_qualified=False,
                       artifact_kind="staged_userland_batch", os_boot_verified=False,
                       native_execution_verified=False, shared_cache_processed=False)
        if sosetta_domain is not None:
            summary["sosetta_exclusive_domain_admission"] = sosetta_domain
        path = new_numbered(work, "summary")
        write_json(path, summary)
        return summary, path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--plain-pointer-abi", action="store_true", required=True)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    summary, path = run_batch(args.manifest, args.work, plain_pointer_abi=args.plain_pointer_abi, resume=args.resume)
    admitted = summary["exclusive_domain_admission"]["admitted"]
    if "sosetta_exclusive_domain_admission" in summary:
        admitted &= summary["sosetta_exclusive_domain_admission"]["admitted"]
    print(json.dumps(dict(summary=str(path), staged=summary["staged"], failed=summary["failed"],
                         reused=summary["reused"], complete=summary["complete"],
                         domain_admitted=admitted, os_boot_verified=False)))
    return 0 if summary["complete"] else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error, ImportError, KeyError, IndexError, TypeError) as error:
        print(f"route-a-batch: {error}", file=sys.stderr)
        raise SystemExit(2)
