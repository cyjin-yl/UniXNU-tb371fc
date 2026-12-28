#!/usr/bin/env python3
"""Prepare portable Sosetta cases and verify externally executed guest results.

``prepare`` builds the unchanged freestanding Linux guest and obtains reference
outcomes from the source QEMU model. Copy the guest, ``lowered.cases`` and
``original.cases`` to an AArch64 Linux/Android device, then run each input through
the guest's standard input/output. CPU affinity and transport are the caller's
responsibility; this command neither connects to nor changes a device.

``verify`` requires an execution-record JSON with schema
``sosetta-replay-execution-v1``, ``execution_kind`` (``native`` or
``qemu-control``), a nonempty ``label``, ``bundle_sha256``, ``guest_sha256``,
``lowered_input_sha256``, ``original_input_sha256``,
``lowered_output_sha256``, ``original_output_sha256``, and both
``lowered_exit_code`` and ``original_exit_code``. The caller records those
identities and exit codes at execution; additional device/affinity observations
are retained in the report. This binds the comparison to that external record,
but is not remote attestation of its device or affinity claims.

Only a sound source oracle with no substituted or skipped reference cases can
produce ``all_original_semantics_verified=true``. Native instruction execution
does not establish Darwin or XNU boot, shared-cache coverage, or memory-order
equivalence under concurrent execution.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))

from sosetta_probe import run as probe                         # noqa: E402

HEADER = struct.Struct("<4I")
MAX_CASES = 65536
PAYLOADS = ("sosetta-guest", "lowered.cases", "original.cases", "expected.outcomes")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=digest(raw))


def encode_records(layout, records):
    require(0 < len(records) <= MAX_CASES, "record count must be between 1 and 65536")
    require(all(len(record) == layout.size for record in records), "record size differs")
    return HEADER.pack(probe.MAGIC, 1, len(records), layout.size) + b"".join(records)


def decode_records(raw, layout, label, count=None):
    require(len(raw) >= HEADER.size, f"{label}: truncated header")
    magic, version, found, size = HEADER.unpack_from(raw)
    require(magic == probe.MAGIC and version == 1, f"{label}: unsupported header")
    require(0 < found <= MAX_CASES and size == layout.size, f"{label}: invalid count/record size")
    require(count is None or found == count, f"{label}: record count differs")
    require(len(raw) == HEADER.size + found * size, f"{label}: truncated or trailing records")
    return [layout.unpack_from(raw, HEADER.size + index * size) for index in range(found)]


def generate(target, seed, count, oracle):
    rng = random.Random(seed)
    originals, references, lowered, records, families = [], [], [], [], []
    for feature, generator in probe.FAMILIES:
        start = len(records)
        rejected, exceptions, forms = Counter(), Counter(), Counter()
        generated = skipped = substituted = 0
        cases = list(generator(rng, count))
        for (word, case), row in zip(cases, probe.lowerings([word for word, _ in cases], target.name)):
            generated += 1
            if "reject" in row:
                rejected[row["reject"]] += 1
                continue
            lowering = row["lowering"]
            require(lowering is not None, f"missing lowering for {word:#010x}")
            reference, why = probe.reference(feature, word, case, oracle)
            if why:
                exceptions[why] += 1
            if reference is None:
                skipped += 1
                continue
            # Enforce the guest limit before retaining another three ~1 KiB
            # records. A large base count expands across all instruction forms.
            require(len(records) < MAX_CASES, "generated case count exceeds guest limit")
            substituted += reference != word
            site, island = probe.placed(row)
            originals.append(probe.pack(case, [word, probe.BRK]))
            references.append(probe.pack(case, [reference, probe.BRK]))
            lowered.append(probe.pack(case, site, island))
            records.append(dict(feature=feature, word=f"{word:#010x}", rule=lowering["rule"],
                                reference_is_original=reference == word))
            forms[f"{lowering['rule']}:{lowering['kind']}:{lowering['strategy']}"] += 1
        families.append(dict(feature=feature, start=start, cases=len(records) - start,
                             generated=generated, rejected=dict(rejected),
                             source_model_exceptions=dict(exceptions), skipped=skipped,
                             substituted=substituted, forms=dict(sorted(forms.items()))))
    return originals, references, lowered, records, families


def prepare(args):
    output = args.output.resolve()
    require(not output.is_relative_to(ROOT), "output must be outside the source repository")
    require(0 < args.cases <= MAX_CASES, "--cases must be positive and bounded")
    output.mkdir(parents=True)
    target = probe.sosetta_cli.load(args.target)
    clang, qemu = probe.tool(args.clang), probe.tool(args.qemu)
    guest, command = probe.build(output, clang)
    oracle = probe.oracle_checks(qemu["invocation"], guest)
    originals, references, lowered, records, families = generate(target, args.seed, args.cases, oracle)
    require(0 < len(records) <= MAX_CASES, "generated case count exceeds guest limit")
    expected = probe.execute(qemu["invocation"], probe.SOURCE_MODEL, guest, references)
    require(all(outcome[probe.SIGNAL] == probe.SIGTRAP and outcome[probe.PC] == probe.CODE_VA + 4
                for outcome in expected), "source model failed to complete a reference case")
    if not oracle["fcmla_4h_inactive_lanes"]:
        words = [int(row["word"], 16) for row in records]
        controls, changed = probe.check_indexed_fpsr(qemu["invocation"], guest, words, originals, expected)
        require(controls == 8 * args.cases, "incomplete indexed .4h source controls")
        for i in changed:
            require(records[i]["feature"] == "FEAT_FCMA", "unexpected source control")
            records[i]["reference_is_original"] = False
        family = next(f for f in families if f["feature"] == "FEAT_FCMA")
        family["substituted"] += len(changed)
        family["source_model_exceptions"]["inactive_half_fpsr"] = len(changed)
    for name, layout, values in (
            ("original.cases", probe.CASE, originals),
            ("lowered.cases", probe.CASE, lowered),
            ("expected.outcomes", probe.OUTCOME, [probe.OUTCOME.pack(*item) for item in expected])):
        (output / name).write_bytes(encode_records(layout, values))
    manifest = dict(schema="sosetta-replay-bundle-v1", target=target.summary, sosetta_cli=probe.sosetta_cli.binding(),
                    seed=args.seed, base_cases=args.cases, total_cases=len(records),
                    source_model=probe.SOURCE_MODEL, source_model_checks=oracle,
                    source_model_sound=all(oracle.values()), tools=dict(clang=clang, qemu=qemu),
                    build_command=command, files={name: identity(output / name) for name in PAYLOADS},
                    sources={str(path.relative_to(ROOT)): probe.sha256(path)
                             for path in [HERE / "guest.c", HERE / "run.py", Path(__file__)]},
                    families=families, records=records,
                    scope="single-instruction state and arena equivalence; no concurrency or OS boot")
    (output / "bundle.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(bundle=str(output), total_cases=len(records),
                          source_model_sound=manifest["source_model_sound"],
                          substituted=sum(item["substituted"] for item in families),
                          skipped=sum(item["skipped"] for item in families)), sort_keys=True))
    return 0


def load_bundle(directory):
    manifest = json.loads((directory / "bundle.json").read_text())
    require(manifest.get("schema") == "sosetta-replay-bundle-v1", "unsupported bundle schema")
    count = manifest["total_cases"]
    require(type(count) is int and 0 < count <= MAX_CASES, "invalid bundle count")
    require(set(manifest["files"]) == set(PAYLOADS), "bundle payload list differs")
    for name in PAYLOADS:
        require(identity(directory / name) == manifest["files"][name], f"bundle identity differs: {name}")
    for name in ("original.cases", "lowered.cases"):
        decode_records((directory / name).read_bytes(), probe.CASE, name, count)
    expected = decode_records((directory / "expected.outcomes").read_bytes(), probe.OUTCOME,
                              "expected.outcomes", count)
    require(all(item[probe.SIGNAL] == probe.SIGTRAP and item[probe.PC] == probe.CODE_VA + 4
                for item in expected), "bundle reference did not complete")
    require(len(manifest["records"]) == count, "case metadata count differs")
    end = 0
    for family in manifest["families"]:
        require(family["start"] == end and type(family["cases"]) is int and family["cases"] >= 0,
                "family ranges overlap or have gaps")
        end += family["cases"]
        require(family["generated"] == family["cases"] + family["skipped"] +
                sum(family["rejected"].values()), "family accounting differs")
        rows = manifest["records"][family["start"]:end]
        require(all(row["feature"] == family["feature"] and
                    type(row["reference_is_original"]) is bool for row in rows),
                "family case metadata differs")
        require(sum(not row["reference_is_original"] for row in rows) == family["substituted"],
                "substituted reference count differs")
    require(end == count, "family ranges do not cover the bundle")
    checks = manifest["source_model_checks"]
    required_checks = {"ldapur_signed_offset", "fjcvtzs_flushed_denormal_clears_z"}
    if any(f["feature"] == "FEAT_FCMA" for f in manifest["families"]):
        required_checks.add("fcmla_4h_inactive_lanes")
    require(set(checks) == required_checks
            and all(type(value) is bool for value in checks.values()), "invalid source-model checks")
    require(manifest["source_model_sound"] == all(checks.values()), "source-model soundness differs")
    return manifest, expected


def verify(args):
    manifest, expected = load_bundle(args.bundle)
    count = manifest["total_cases"]
    lowered_raw, original_raw = args.lowered_outcomes.read_bytes(), args.original_outcomes.read_bytes()
    actual = decode_records(lowered_raw, probe.OUTCOME, "lowered outcomes", count)
    original = decode_records(original_raw, probe.OUTCOME, "original outcomes", count)
    execution = json.loads(args.execution_record.read_text())
    require(execution.get("schema") == "sosetta-replay-execution-v1", "unsupported execution schema")
    require(execution.get("execution_kind") in ("native", "qemu-control"), "invalid execution kind")
    require(isinstance(execution.get("label"), str) and execution["label"].strip(), "missing execution label")
    bindings = dict(bundle_sha256=probe.sha256(args.bundle / "bundle.json"),
                    guest_sha256=manifest["files"]["sosetta-guest"]["sha256"],
                    lowered_input_sha256=manifest["files"]["lowered.cases"]["sha256"],
                    original_input_sha256=manifest["files"]["original.cases"]["sha256"],
                    lowered_output_sha256=digest(lowered_raw), original_output_sha256=digest(original_raw))
    for name, value in bindings.items():
        require(execution.get(name) == value, f"execution identity differs: {name}")
    require(all(type(execution.get(name)) is int and execution[name] == 0
                for name in ("lowered_exit_code", "original_exit_code")),
            "guest execution did not exit successfully")
    families, failures = [], 0
    for source in manifest["families"]:
        start, size = source["start"], source["cases"]
        different = undefined = 0
        samples = []
        for index in range(start, start + size):
            fields = probe.difference(expected[index], actual[index])
            trapped = original[index][probe.SIGNAL] == probe.SIGILL and original[index][probe.PC] == probe.CODE_VA
            undefined += trapped
            if fields:
                different += 1
            if (fields or not trapped) and len(samples) < 8:
                samples.append(dict(index=index, **manifest["records"][index], fields=fields,
                                    original_raises_sigill=trapped))
        passed = different == 0 and undefined == size
        failures += not passed
        families.append(dict(source, identical=size - different, different=different,
                             original_raises_sigill=undefined, passed=passed, samples=samples))
    substituted = sum(item["substituted"] for item in families)
    skipped = sum(item["skipped"] for item in families)
    passed = failures == 0
    original_semantics = passed and manifest["source_model_sound"] and not substituted and not skipped
    report = dict(schema="sosetta-replay-result-v1", complete=True, passed=passed,
                  total_cases=count, target=manifest["target"], execution=execution,
                  source_model_checks=manifest["source_model_checks"],
                  source_model_sound=manifest["source_model_sound"],
                  all_original_semantics_verified=original_semantics,
                  physical_execution_verified=passed and execution["execution_kind"] == "native",
                  native_original_semantics_verified=original_semantics and execution["execution_kind"] == "native",
                  substituted=substituted, skipped=skipped, families=families,
                  compared_fields=[field for field in probe.FIELDS if field not in ("fault", "code")],
                  ignored_fields={"fault": "OS-specific signal address", "code": "OS-specific si_code"},
                  scope=manifest["scope"],
                  provenance="Device and affinity are observations supplied in the execution record; not remote attestation.")
    with args.report.open("x") as output:
        output.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(report=str(args.report), passed=passed, total_cases=count,
                          native_original_semantics_verified=report["native_original_semantics_verified"]), sort_keys=True))
    return 0 if passed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare", help="export guest, input streams and QEMU reference outcomes")
    prep.add_argument("--output", type=Path, required=True)
    prep.add_argument("--target", default="sm8250-kryo585")
    prep.add_argument("--seed", type=int, default=20261201)
    prep.add_argument("--cases", type=int, default=160)
    prep.add_argument("--clang", default="clang")
    prep.add_argument("--qemu", default="qemu-aarch64")
    prep.set_defaults(action=prepare)
    check = commands.add_parser("verify", help="compare recorded native or control outcomes")
    check.add_argument("--bundle", type=Path, required=True)
    check.add_argument("--lowered-outcomes", type=Path, required=True)
    check.add_argument("--original-outcomes", type=Path, required=True)
    check.add_argument("--execution-record", type=Path, required=True)
    check.add_argument("--report", type=Path, required=True)
    check.set_defaults(action=verify)
    args = parser.parse_args(argv)
    try:
        return args.action(args)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        parser.exit(2, f"sosetta replay: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
