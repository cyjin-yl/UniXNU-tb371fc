#!/usr/bin/env python3
"""Execute exactly the instruction words a cache audit lowers, on the target itself.

``run.py`` and ``replay.py`` draw random encodings of each rule family. This
command instead takes the words a real audit names (``lowered_unique_words`` of
``sosetta cache-audit``) and runs every one of them, in each form the planner
uses for it (its own island, and the shared helper where one exists).

``prepare`` (host) asks the Rust translator for each word's lowering, obtains the
reference outcome of the original instruction from the source QEMU model, and
writes a plan: the code of every row and SHA-256 digests of what the target must
produce. The case streams are a pure function of the plan, so they are not part
of what is copied.

``execute`` (target) needs only this file, ``run.py``, ``sosetta_cli.py``, the
guest and the plan. It regenerates the case streams, checks them against the
plan's digests, runs the guest pinned to each requested CPU and compares there:
the outcomes stay on the device and the execution record carries their digests.
That keeps the transfer small; it also means the comparison is this script's,
run on the device, and the record is an observation, not remote attestation.

``verify`` (host) binds an execution record to the plan and writes the result.

Compared per case: x0-x30, SP, PC, NZCV, FPCR, FPSR, V0-V31, the arena hash and
the terminating signal. A counter read (``CNTVCTSS_EL0``) cannot be compared by
value. Such a case reads the plain counter into a scratch register first, and
the check is on order: the scratch read is not later than the lowered read (the
lowering begins with ISB), and the lowered read is not later than the scratch
read of the next case, which follows an exception return. The last counter case
therefore has no upper bound. The two registers are excluded from the digest.

Single instructions from a complete register state: no concurrency, no memory
ordering, no Darwin or XNU.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))

from sosetta_probe import run as probe                         # noqa: E402

PLAN, EXECUTION, RESULT = ("sosetta-real-words-plan-v1", "sosetta-real-words-execution-v1",
                           "sosetta-real-words-result-v1")
FEATURES = ("FEAT_ECV", "FEAT_JSCVT", "FEAT_SB", "FEAT_SHA3")
CNTVCT = 0xD53BE040                      # mrs xt, cntvct_el0
FAULT, CODE = probe.FIELDS.index("fault"), probe.FIELDS.index("code")
MAX_CASES = 65536


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hexes(words):
    return [f"{word:#010x}" for word in words]


def plan_rows(words_by_feature, target):
    """One row per word and form: the code the target runs and the code the source model runs."""
    require(set(words_by_feature) <= set(FEATURES), "unsupported feature: "
            + ", ".join(sorted(set(words_by_feature) - set(FEATURES))))
    rows = []
    for feature in sorted(words_by_feature):
        words = sorted({int(word, 16) for word in words_by_feature[feature]})
        counter = feature == "FEAT_ECV"
        site_va = probe.CODE_VA + (4 if counter else 0)
        lowered = probe.sosetta_cli.lower(words, target=target, site_va=site_va,
                                          pool_va=probe.CODE_VA + probe.ISLAND_OFF,
                                          pool_bytes=4 * probe.ISLAND_WORDS)
        for word, row in zip(words, lowered):
            lowering = row.get("lowering")
            require("reject" not in row and lowering, f"{word:#010x} has no lowering")
            require(lowering["kind"] == "island", f"{word:#010x} lowers {lowering['kind']}, not through an island")
            require(lowering.get("stack_bytes", 0) in (0, probe.FRAME), f"{word:#010x} borrows an unexpected frame")
            forms = [("island", row["island"]["site_word"], row["island"]["words"])]
            if "shared" in row:
                shared = row["shared"]
                pool = probe.CODE_VA + probe.ISLAND_OFF
                require(shared["helper_va"] == pool and
                        shared["trampoline_va"] == pool + 4 * len(shared["helper_words"]),
                        f"{word:#010x}: shared helper and trampoline are not contiguous from the pool start")
                forms.append(("shared", shared["site_word"],
                              list(shared["helper_words"]) + list(shared["trampoline_words"])))
            before, ignore, ordered = [], [], []
            if counter:
                require(word & 0xFFFFFFE0 == 0xD53BE0C0, f"{word:#010x} is not mrs xt, cntvctss_el0")
                rt = word & 31
                scratch = 9 if rt != 9 else 10
                before = [CNTVCT | scratch]
                ordered = [f"x{scratch}"] + ([f"x{rt}"] if rt != 31 else [])
                ignore = sorted(ordered)
            for form, site_word, island in forms:
                rows.append(dict(feature=feature, word=f"{word:#010x}", rule=lowering["rule"],
                                 strategy=lowering["strategy"], form=form,
                                 site=hexes(before + [site_word, probe.BRK]), island=hexes(island),
                                 reference=hexes(before + [word, probe.BRK]), ignore=ignore, ordered=ordered))
    return rows


def shaped(feature, word, rng):
    case = probe.state(rng)
    if feature == "FEAT_JSCVT":
        rn = word >> 5 & 31
        case["v"][16 * rn:16 * rn + 8] = struct.pack("<Q", probe.jscvt_input(rng))
    return case


def materialize(plan):
    """The three case streams of a plan; nothing but the plan and its seed decides them."""
    rng = random.Random(plan["seed"])
    lowered, original, reference = [], [], []
    for row in plan["rows"]:
        word = int(row["word"], 16)
        site, island, source = ([int(item, 16) for item in row[name]] for name in ("site", "island", "reference"))
        for _ in range(plan["states"]):
            case = shaped(row["feature"], word, rng)
            lowered.append(probe.pack(case, site, island))
            original.append(probe.pack(case, [word, probe.BRK]))
            reference.append(probe.pack(case, source))
    require(0 < len(lowered) <= MAX_CASES, "case count must be between 1 and 65536")
    return lowered, original, reference


def stream(records):
    return struct.pack("<4I", probe.MAGIC, 1, len(records), probe.CASE.size) + b"".join(records)


def projected(outcome, ignore):
    values = list(outcome)
    for index in [FAULT, CODE] + [probe.FIELDS.index(name) for name in ignore]:
        values[index] = 0
    return probe.OUTCOME.pack(*values)


def digests(plan, outcomes):
    """Per-row and whole-stream digests of the compared fields."""
    states, whole, rows = plan["states"], hashlib.sha256(), []
    for index, row in enumerate(plan["rows"]):
        part = b"".join(projected(item, row["ignore"]) for item in outcomes[index * states:(index + 1) * states])
        whole.update(part)
        rows.append(digest(part)[:16])
    return rows, whole.hexdigest()


def order_violations(plan, outcomes):
    """Adjacent decreases in the chain of counter reads, in execution order."""
    states, chain = plan["states"], []
    for index, row in enumerate(plan["rows"]):
        for item in outcomes[index * states:(index + 1) * states]:
            chain += [item[probe.FIELDS.index(name)] for name in row["ordered"]]
    return sum(later < earlier for earlier, later in zip(chain, chain[1:])), len(chain)


def run_guest(command, blob, count):
    done = subprocess.run(command, input=blob, capture_output=True, timeout=1800)
    raw = done.stdout
    require(done.returncode == 0, f"guest exited with status {done.returncode}: "
            + done.stderr.decode("utf-8", "replace")[:200])
    require(len(raw) == 16 + count * probe.OUTCOME.size and
            struct.unpack_from("<4I", raw) == (probe.MAGIC, 1, count, probe.OUTCOME.size), "malformed guest output")
    return raw, [probe.OUTCOME.unpack_from(raw, 16 + index * probe.OUTCOME.size) for index in range(count)]


def load_plan(path):
    raw = Path(path).read_bytes()
    plan = json.loads(raw)
    require(plan.get("schema") == PLAN, "unsupported plan schema")
    require(type(plan["states"]) is int and plan["states"] > 0 and plan["rows"], "empty plan")
    require(plan["cases"] == plan["states"] * len(plan["rows"]), "plan case count differs")
    return plan, digest(raw)


def prepare(args):
    output = args.output.resolve()
    require(not output.is_relative_to(ROOT), "output must be outside the source repository")
    source = json.loads(args.words.read_text())
    words = source.get("lowered_unique_words", source)
    require(isinstance(words, dict) and words and all(isinstance(item, list) for item in words.values()),
            "--words needs a cache-audit report or its lowered_unique_words object")
    output.mkdir(parents=True)
    target = probe.sosetta_cli.load(args.target)
    clang, qemu = probe.tool(args.clang), probe.tool(args.qemu)
    guest, command = probe.build(output, clang)
    oracle = probe.oracle_checks(qemu["invocation"], guest)
    plan = dict(schema=PLAN, seed=args.seed, states=args.states, rows=plan_rows(words, target.name))
    lowered, original, reference = materialize(plan)
    expected = probe.execute(qemu["invocation"], probe.SOURCE_MODEL, guest, reference)
    for row, outcome in zip([row for row in plan["rows"] for _ in range(args.states)], expected):
        require(outcome[probe.SIGNAL] == probe.SIGTRAP and
                outcome[probe.PC] == probe.CODE_VA + 4 * (len(row["reference"]) - 1),
                f"source model did not complete {row['word']}")
    rows, whole = digests(plan, expected)
    for row, value in zip(plan["rows"], rows):
        row["expected"] = value
    plan.update(
        cases=len(lowered), expected_projection_sha256=whole,
        lowered_cases_sha256=digest(stream(lowered)), original_cases_sha256=digest(stream(original)),
        guest=dict(bytes=guest.stat().st_size, sha256=probe.sha256(guest)),
        build_command=["clang"] + [Path(item).name if "/" in item else item for item in command[1:]],
        target=target.summary, sosetta_cli=probe.sosetta_cli.binding(),
        source_model=probe.SOURCE_MODEL, source_model_checks=oracle, source_model_sound=all(oracle.values()),
        # A plan is meant to be published: tool identities without the paths of this host.
        tools={name: dict(sha256=item["sha256"], version=item["version"])
               for name, item in dict(clang=clang, qemu=qemu).items()},
        words=dict(sha256=digest(json.dumps(words, sort_keys=True).encode()),
                   by_feature={feature: len(set(items)) for feature, items in sorted(words.items())}),
        sources={str(path.relative_to(ROOT)): probe.sha256(path)
                 for path in [HERE / "guest.c", HERE / "run.py", Path(__file__)]},
        compared_fields=[field for field in probe.FIELDS if field not in ("fault", "code")],
        scope="single-instruction state and arena equivalence; no concurrency or OS boot")
    (output / "plan.json").write_text(json.dumps(plan, sort_keys=True, separators=(",", ":")) + "\n")
    print(json.dumps(dict(plan=str(output / "plan.json"), rows=len(plan["rows"]), cases=plan["cases"],
                          source_model_sound=plan["source_model_sound"]), sort_keys=True))
    return 0


def text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def execute(args):
    plan, plan_sha = load_plan(args.plan)
    lowered, original, _ = materialize(plan)
    blobs = dict(lowered=stream(lowered), original=stream(original))
    require(digest(blobs["lowered"]) == plan["lowered_cases_sha256"] and
            digest(blobs["original"]) == plan["original_cases_sha256"],
            "regenerated case streams differ from the plan")
    guest = args.guest.resolve()
    require(probe.sha256(guest) == plan["guest"]["sha256"], "guest differs from the plan")
    runner = args.runner.split() if args.runner else []
    count, clusters = plan["cases"], []
    for cpu in args.cpus:
        os.sched_setaffinity(0, {cpu})
        raw, actual = run_guest(runner + [str(guest)], blobs["lowered"], count)
        raw_original, trapped = run_guest(runner + [str(guest)], blobs["original"], count)
        rows, whole = digests(plan, actual)
        different = [index for index, (row, value) in enumerate(zip(plan["rows"], rows)) if value != row["expected"]]
        violations, reads = order_violations(plan, actual)
        base = f"/sys/devices/system/cpu/cpu{cpu}"
        clusters.append(dict(
            cpu=cpu, affinity=sorted(os.sched_getaffinity(0)),
            midr_el1=text(f"{base}/regs/identification/midr_el1"),
            max_freq_khz=text(f"{base}/cpufreq/cpuinfo_max_freq"),
            lowered_output_sha256=digest(raw), original_output_sha256=digest(raw_original),
            projection_sha256=whole, rows_different=len(different),
            different_rows=[dict(index=index, word=plan["rows"][index]["word"], form=plan["rows"][index]["form"])
                            for index in different[:16]],
            original_raises_sigill=sum(item[probe.SIGNAL] == probe.SIGILL and item[probe.PC] == probe.CODE_VA
                                       for item in trapped),
            counter_reads=reads, counter_order_violations=violations))
    record = dict(schema=EXECUTION, execution_kind=args.kind, label=args.label, plan_sha256=plan_sha,
                  guest_sha256=plan["guest"]["sha256"], lowered_cases_sha256=plan["lowered_cases_sha256"],
                  original_cases_sha256=plan["original_cases_sha256"], cases=count, runner=runner,
                  machine=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                  script_sha256=probe.sha256(Path(__file__)), clusters=clusters)
    with args.output.open("x") as output:
        output.write(json.dumps(record, indent=1, sort_keys=True) + "\n")
    print(json.dumps(dict(cases=count, clusters=[dict(
        cpu=item["cpu"], identical=item["projection_sha256"] == plan["expected_projection_sha256"],
        rows_different=item["rows_different"], original_raises_sigill=item["original_raises_sigill"],
        counter_order_violations=item["counter_order_violations"]) for item in clusters]), sort_keys=True))
    return 0


def verify(args):
    plan, plan_sha = load_plan(args.plan)
    execution = json.loads(args.execution.read_text())
    require(execution.get("schema") == EXECUTION, "unsupported execution schema")
    require(execution.get("execution_kind") in ("native", "qemu-control"), "invalid execution kind")
    require(isinstance(execution.get("label"), str) and execution["label"].strip(), "missing execution label")
    for name, value in dict(plan_sha256=plan_sha, guest_sha256=plan["guest"]["sha256"], cases=plan["cases"],
                            lowered_cases_sha256=plan["lowered_cases_sha256"],
                            original_cases_sha256=plan["original_cases_sha256"]).items():
        require(execution.get(name) == value, f"execution identity differs: {name}")
    require(execution.get("clusters"), "execution has no cluster")
    reads = sum(len(row["ordered"]) for row in plan["rows"]) * plan["states"]
    clusters, passed = [], True
    for item in execution["clusters"]:
        good = (item["projection_sha256"] == plan["expected_projection_sha256"] and item["rows_different"] == 0
                and item["original_raises_sigill"] == plan["cases"] and item["counter_reads"] == reads
                and item["counter_order_violations"] == 0)
        passed = passed and good
        clusters.append(dict(item, identical=plan["cases"] if good else None, passed=good))
    by_feature = {}
    for row in plan["rows"]:
        entry = by_feature.setdefault(row["feature"], dict(words=set(), rows=0, forms={}))
        entry["words"].add(row["word"])
        entry["rows"] += 1
        entry["forms"][f"{row['rule']}:{row['form']}:{row['strategy']}"] = \
            entry["forms"].get(f"{row['rule']}:{row['form']}:{row['strategy']}", 0) + 1
    features = {feature: dict(words=len(entry["words"]), rows=entry["rows"], cases=entry["rows"] * plan["states"],
                              forms=dict(sorted(entry["forms"].items())))
                for feature, entry in sorted(by_feature.items())}
    native = execution["execution_kind"] == "native"
    report = dict(
        schema=RESULT, complete=True, passed=passed, plan_sha256=plan_sha,
        unique_words=sum(item["words"] for item in features.values()), rows=len(plan["rows"]),
        states_per_row=plan["states"], cases=plan["cases"],
        cluster_executions=plan["cases"] * len(clusters), features=features,
        words=[dict(feature=row["feature"], word=row["word"], rule=row["rule"], form=row["form"])
               for row in plan["rows"]],
        target=plan["target"], sosetta_cli=plan["sosetta_cli"], guest=plan["guest"], tools=plan["tools"],
        sources=plan["sources"], seed=plan["seed"], source_model=plan["source_model"],
        source_model_checks=plan["source_model_checks"], source_model_sound=plan["source_model_sound"],
        expected_projection_sha256=plan["expected_projection_sha256"],
        execution={key: value for key, value in execution.items() if key != "clusters"}, clusters=clusters,
        physical_execution_verified=passed and native,
        native_original_semantics_verified=passed and native and plan["source_model_sound"],
        compared_fields=plan["compared_fields"],
        ignored_fields={"fault": "OS-specific signal address", "code": "OS-specific si_code",
                        "counter registers": "a counter read and the scratch read before it; checked by order"},
        comparison="on the executing device, by SHA-256 of the compared fields against the plan's digests of the "
                   "source-model outcomes; the outcome files stayed there and only their digests are recorded",
        counter_order="scratch read <= lowered read <= scratch read of the next case; the last case has no upper bound",
        scope=plan["scope"], os_boot_verified=False, apple_userspace_verified=False,
        provenance="Device and affinity are observations in the execution record; not remote attestation.")
    with args.report.open("x") as output:
        output.write(json.dumps(report, indent=1, sort_keys=True) + "\n")
    print(json.dumps(dict(report=str(args.report), passed=passed, cases=plan["cases"], clusters=len(clusters),
                          native_original_semantics_verified=report["native_original_semantics_verified"]),
                     sort_keys=True))
    return 0 if passed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare", help="plan the words of an audit and digest their reference outcomes")
    prep.add_argument("--words", type=Path, required=True,
                      help="cache-audit report (default mode) or its lowered_unique_words object")
    prep.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    prep.add_argument("--target", default="sm8250-kryo585")
    prep.add_argument("--seed", type=int, default=20261203)
    prep.add_argument("--states", type=int, default=16, help="register states per word and form")
    prep.add_argument("--clang", default="clang")
    prep.add_argument("--qemu", default="qemu-aarch64")
    prep.set_defaults(action=prepare)
    run = commands.add_parser("execute", help="run a plan here, pinned to each CPU, and compare")
    run.add_argument("--plan", type=Path, required=True)
    run.add_argument("--guest", type=Path, required=True)
    run.add_argument("--cpus", type=lambda value: [int(item) for item in value.split(",")], required=True)
    run.add_argument("--kind", choices=("native", "qemu-control"), required=True)
    run.add_argument("--label", required=True, help="what executed this, without serial numbers")
    run.add_argument("--runner", help="command prefix for a control run, e.g. 'qemu-aarch64 -cpu cortex-a77'")
    run.add_argument("--output", type=Path, required=True)
    run.set_defaults(action=execute)
    check = commands.add_parser("verify", help="bind an execution record to its plan")
    check.add_argument("--plan", type=Path, required=True)
    check.add_argument("--execution", type=Path, required=True)
    check.add_argument("--report", type=Path, required=True)
    check.set_defaults(action=verify)
    args = parser.parse_args(argv)
    try:
        return args.action(args)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        parser.exit(2, f"sosetta real words: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
