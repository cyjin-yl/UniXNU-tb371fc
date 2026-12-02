#!/usr/bin/env python3
"""Derive the decision tables Sosetta's Rust core reads from the pinned decoders.

`scan.c` asks Capstone and LLVM about every 32-bit word and writes one reduced
decision diagram per 2^20-word chunk. This step runs those scans, maps LLVM
mnemonics to the feature a target would need, joins the chunks into one diagram
over all 32 bits and writes four text tables:

  walk.table             how the control-flow walk sees a word (target independent)
  writes.table           which general registers and flags a word writes
  <target>.table         whether a non-system word is native on one target CPU
  <target>.names.table   the mnemonic LLVM prints for each word <target>.table
                         calls foreign by name (undefined for other words)

A diagram node tests one bit of the word and names two successors; a leaf is a
small integer whose fields the table's own header describes. Looking a word up
follows at most 32 nodes. The tables are data derived from the decoders, not
hand-written decoding logic, and say which decoders and feature sets they came
from. A table is refused when any consistency count of the scan is nonzero.

Build the scanner against the pinned decoders (the Python wheel of capstone
5.0.6 ships the library and headers; LLVM 18 provides libLLVM), for example:

  CS=$(python3 -c "import capstone, os; print(os.path.dirname(capstone.__file__))")
  cc -O2 -o scan scripts/sosetta_tables/scan.c -I$CS/include -L$CS/lib -l:libcapstone.so \
     -L/usr/lib/llvm-18/lib -l:libLLVM.so.18.1 -Wl,-rpath,$CS/lib:/usr/lib/llvm-18/lib

A full run asks the decoders about 2^32 words three times; on four cores it
takes about forty minutes. Scan outputs in --work are reused when present.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
LEAF = 0x80000000
CHUNK_BITS = 20

# The feature set the walk's LLVM fallback decodes with, and the wider one used
# for the two fixed PAuth-LR words and for naming what a target lacks. These
# must stay equal to LLVM_FEATURES in scripts/route_a_zeta/zeta_userland_code.py
# for as long as that walk exists; tests/test_route_a_sosetta_tables.py checks.
WALK_FEATURES = ("+v9.5a,+sve2,+sve2-aes,+sve2-sha3,+sve2-sm4,+sve2-bitperm,+sve2p1,+sme2p1,+sme-f64f64,"
                 "+sme-i16i64,+sme-f16f16,+sme-lutv2,+bf16,+i8mm,+mops,+cssc,+sha3,+sm4,+fp16fml,+rcpc3,+lse128,"
                 "+the,+d128,+gcs,+ite,+lut,+faminmax,+fp8,+jsconv,+complxnum,+rand,+mte,+ls64,+wfxt,+hbc,+flagm,"
                 "+altnzcv,+pauth,+predres,+sb,+specrestrict,+ssbs,+tme")
WIDE_FEATURES = WALK_FEATURES + ",+pauth-lr"

FLOW = ("undecodable", "straight", "add_sp", "udf", "b", "bl", "bcond", "cbz", "stop", "indirect",
        "call_indirect")
FORM = ("none", "adr", "adrp", "add_x_imm", "ldrsw_dispatch", "add_dispatch", "br_x16", "clamp_select",
        "cmp_x16_imm", "cmp_x16_reg", "mov_const", "adr_other")
EXCLUSIVE = ("none", "load", "end")
STATUS = ("native", "foreign", "privileged", "unknown", "system")
FIXED = {1: "FEAT_S1POE2", 2: "APPLE_AMX", 3: "FEAT_PAuth_LR"}

# LLVM mnemonic -> the feature a word needs, for words that decode only with
# features the target lacks. Advanced SIMD forms sharing a mnemonic (abs, cnt,
# smax ...) decode natively and never reach this table; only the newer
# general-register forms do. The first matching row wins.
FEATURE_BY_MNEMONIC = tuple((re.compile(pattern), feature) for pattern, feature in (
    (r"auti[ab]171615|paci[ab]171615|(pac|aut)i[ab]sppcr?|pacnbi[ab]sppc|reta[ab]sppcr?", "FEAT_PAuth_LR"),
    (r"pac[id]z?[ab]|aut[id]z?[ab]|xpac[id]|pacga|bl?ra[ab]z?|e?reta[ab]|ldra[ab]", "FEAT_PAuth"),
    (r"fjcvtzs", "FEAT_JSCVT"), (r"fcmla|fcadd", "FEAT_FCMA"),
    (r"ldapur(b|h|sb|sh|sw)?|stlur[bh]?", "FEAT_LRCPC2"),
    (r"rmif|setf8|setf16", "FEAT_FlagM"), (r"frint(32|64)[xz]", "FEAT_FRINTTS"),
    (r"eor3|bcax|rax1|xar", "FEAT_SHA3"), (r"sha512(h2?|su[01])", "FEAT_SHA512"),
    (r"sm3(ss1|tt[12][ab]|partw[12])", "FEAT_SM3"), (r"sm4e(key)?", "FEAT_SM4"),
    (r"fml[as]l2?", "FEAT_FHM"),
    (r"irg|gmi|addg|subg|subps?|cmpp|stz?2?g|stgp|ldgm?|stz?gm", "FEAT_MTE"),
    (r"usdot|sudot|[us]mmla|usmmla", "FEAT_I8MM"), (r"bf(dot|mmla|mlal[bt]|cvtn2?|cvt)", "FEAT_BF16"),
    (r"abs|cnt|ctz|[su]max|[su]min", "FEAT_CSSC"),
    (r"(cpy|set)[a-z]+", "FEAT_MOPS"), (r"ld64b|st64bv?0?", "FEAT_LS64"),
    (r"tcancel", "FEAT_TME"), (r"bc\.[a-z]+", "FEAT_HBC"),
))


def attribute(mnemonic: str, scalable: bool) -> str:
    """The feature named for a foreign word LLVM decodes as `mnemonic`."""
    for pattern, feature in FEATURE_BY_MNEMONIC:
        if pattern.fullmatch(mnemonic):
            return feature
    return "FEAT_SVE_OR_SME" if scalable else "UNATTRIBUTED"


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Diagram:
    """Hash-consed reduced diagram; a leaf reference is `LEAF | value`."""

    def __init__(self):
        self.nodes, self.index = [], {}

    def make(self, level, low, high):
        if low == high:
            return low
        key = (level, low, high)
        found = self.index.get(key)
        if found is None:
            found = self.index[key] = len(self.nodes)
            self.nodes.append(key)
        return found


class Scan:
    """The chunk diagrams and bookkeeping lines of one scan mode."""

    def __init__(self, prefix, workers):
        self.chunks, self.facts, self.vectors = {}, {}, []
        for worker in range(workers):
            names = {}
            for line in Path(f"{prefix}-{worker}.names").read_text().splitlines():
                fields = line.split("\t")
                if fields[0] == "#vector":
                    self.vectors.append(tuple(int(field, 0) for field in fields[1:]))
                elif fields[0].startswith("#"):
                    key = (fields[0][1:],) + tuple(fields[1:-1])
                    self.facts[key] = self.facts.get(key, 0) + int(fields[-1])
                else:
                    names[int(fields[0])] = fields[1]
            raw = Path(f"{prefix}-{worker}.chunks").read_bytes()
            at = 0
            while at < len(raw):
                magic, chunk, count, root = struct.unpack_from("<4I", raw, at)
                require(magic == 0x4B4E4843 and chunk not in self.chunks, "malformed scan output")
                nodes = [struct.unpack_from("<3I", raw, at + 16 + 12 * index) for index in range(count)]
                at += 16 + 12 * count
                self.chunks[chunk] = (nodes, root, names)
        require(sorted(self.chunks) == list(range(1 << (32 - CHUNK_BITS))), "a scan does not cover every word")
        require(self.facts[("target_mismatches",)] == 0,
                "a decoder printed a branch target that differs from its encoding")
        require(self.facts.get(("form_mismatches",), 0) == 0,
                "a decoder printed an operand that differs from the field the core reads")

    def join(self, diagram, leaf):
        """Root of one diagram over bits 31..0; `leaf(value, names)` maps a scan leaf to a table leaf."""
        layer = []
        for chunk in range(len(self.chunks)):
            nodes, root, names = self.chunks[chunk]
            local, cache = [], {}

            def final(reference):
                if reference & LEAF:
                    value = reference & ~LEAF
                    if value not in cache:
                        cache[value] = LEAF | leaf(value, names)
                    return cache[value]
                return local[reference]

            for level, low, high in nodes:            # children always precede their parents
                local.append(diagram.make(level, final(low), final(high)))
            layer.append(final(root))
        for level in range(CHUNK_BITS, 32):
            layer = [diagram.make(level, layer[2 * index], layer[2 * index + 1]) for index in range(len(layer) // 2)]
        return layer[0]


def restrict(diagram, function, care):
    """A smaller diagram equal to `function` wherever `care` is 1 (Coudert and Madre's restrict).

    Outside the care set the result is arbitrary. `care` has leaves 0 and 1."""
    memo = {}

    def level(reference):
        return -1 if reference & LEAF else diagram.nodes[reference][0]

    def split(reference, at):
        if reference & LEAF or diagram.nodes[reference][0] != at:
            return reference, reference
        return diagram.nodes[reference][1], diagram.nodes[reference][2]

    def visit(function, care):
        if care == LEAF | 0:
            return None                         # nothing to keep: the caller chooses freely
        if care == LEAF | 1 or function & LEAF:
            return function
        key = (function, care)
        if key not in memo:
            at = max(level(function), level(care))
            (f0, f1), (c0, c1) = split(function, at), split(care, at)
            low, high = visit(f0, c0), visit(f1, c1)
            memo[key] = (high if low is None else low if high is None else diagram.make(at, low, high))
        return memo[key]

    result = visit(function, care)
    return LEAF if result is None else result


def agree(diagram, first, second, care):
    """Whether two diagrams have equal leaves on every word where `care` is 1."""
    memo = set()

    def level(reference):
        return -1 if reference & LEAF else diagram.nodes[reference][0]

    def split(reference, at):
        if reference & LEAF or diagram.nodes[reference][0] != at:
            return reference, reference
        return diagram.nodes[reference][1], diagram.nodes[reference][2]

    def visit(a, b, c):
        if c == LEAF | 0 or (a, b, c) in memo:
            return True
        if a & LEAF and b & LEAF and c & LEAF:
            return a == b
        at = max(level(a), level(b), level(c))
        memo.add((a, b, c))
        (a0, a1), (b0, b1), (c0, c1) = split(a, at), split(b, at), split(c, at)
        return visit(a0, b0, c0) and visit(a1, b1, c1)

    return visit(first, second, care)


def reachable(diagram, root):
    """The nodes one root needs, renumbered so that children precede parents."""
    order, seen, stack = [], set(), [(root, False)]
    while stack:
        reference, leaving = stack.pop()
        if reference & LEAF:
            continue
        if leaving:
            order.append(reference)
            continue
        if reference in seen:
            continue
        seen.add(reference)
        _, low, high = diagram.nodes[reference]
        stack += [(reference, True), (high, False), (low, False)]
    number = {reference: index for index, reference in enumerate(order)}
    rename = lambda reference: reference if reference & LEAF else number[reference]
    nodes = [(diagram.nodes[reference][0], rename(diagram.nodes[reference][1]), rename(diagram.nodes[reference][2]))
             for reference in order]
    return nodes, rename(root)


def lookup(nodes, root, word):
    reference = root
    while not reference & LEAF:
        level, low, high = nodes[reference]
        reference = high if word >> level & 1 else low
    return reference & ~LEAF


def emit(path, name, diagram, root, header):
    """Text form: `key value` header lines, a `---` line, then one `level low high` line per node.

    References are hexadecimal node numbers; a leaf is written as `.` and its hexadecimal value."""
    nodes, root = reachable(diagram, root)
    text = lambda reference: f".{reference & ~LEAF:x}" if reference & LEAF else f"{reference:x}"
    body = "".join(f"{level:x} {text(low)} {text(high)}\n" for level, low, high in nodes)
    lines = ["sosetta-table 1", f"name {name}",
             "note generated by scripts/sosetta_tables/build.py; do not edit"]
    lines += header
    lines += [f"root {text(root)}", f"nodes {len(nodes)}",
              f"body-sha256 {hashlib.sha256(body.encode()).hexdigest()}", "---"]
    Path(path).write_text("\n".join(lines) + "\n" + body)
    return nodes, root


def scan_inputs(scanner, target_mattr, workers):
    """Everything a scan's outputs depend on; reused outputs must have been made from exactly this."""
    return dict(scanner_sha256=hashlib.sha256(scanner.read_bytes()).hexdigest(),
                scanner_source_sha256=hashlib.sha256((ROOT / "scripts/sosetta_tables/scan.c").read_bytes()).hexdigest(),
                decoders=decoder_identity(scanner), target_features=target_mattr, walk_features=WALK_FEATURES,
                wide_features=WIDE_FEATURES, workers=workers, chunk_bits=CHUNK_BITS)


def run_scans(scanner, work, target_mattr, workers):
    """Run the three scan modes, `workers` processes each.

    Outputs already in `work` are reused only when `<mode>.inputs.json` beside
    them records exactly the current scan inputs; anything else is refused, so
    a table never carries the provenance of inputs that did not produce it.
    `scan.c` must be the source the scanner binary was built from."""
    work.mkdir(parents=True, exist_ok=True)
    inputs = scan_inputs(scanner, target_mattr, workers)
    jobs = []
    for mode in ("walk", "target", "writes"):
        record = work / f"{mode}.inputs.json"
        outputs = [work / f"{mode}-{worker}.{kind}" for worker in range(workers) for kind in ("chunks", "names")]
        if record.exists() or any(path.exists() for path in outputs):
            require(record.exists() and json.loads(record.read_text()) == inputs and all(map(Path.exists, outputs)),
                    f"{work} holds {mode} scan outputs made from other inputs or left incomplete; use a new --work")
            continue
        for worker in range(workers):
            jobs.append((mode, subprocess.Popen(
                [str(scanner), mode, target_mattr, WALK_FEATURES, WIDE_FEATURES, str(worker), str(workers),
                 str(1 << (32 - CHUNK_BITS)), str(work / f"{mode}-{worker}")])))
    for mode, job in jobs:
        require(job.wait() == 0, f"the {mode} scan failed")
    for mode in {mode for mode, _ in jobs}:
        (work / f"{mode}.inputs.json").write_text(json.dumps(inputs, indent=2, sort_keys=True) + "\n")
    return inputs


def decoder_identity(scanner):
    """What the scanner binary itself reports about the two decoder libraries it runs."""
    result = subprocess.run([str(scanner), "versions"], capture_output=True, text=True, check=True)
    return [line for line in result.stdout.splitlines() if line]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scanner", type=Path, required=True, help="the compiled scan.c")
    parser.add_argument("--work", type=Path, required=True, help="directory for scan outputs (kept between runs)")
    parser.add_argument("--target", default="sm8250-kryo585", help="name in configs/sosetta-targets.json")
    parser.add_argument("--targets", type=Path, default=ROOT / "configs/sosetta-targets.json")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--output", type=Path, default=ROOT / "sosetta/crates/sosetta-core/tables")
    args = parser.parse_args(argv)
    record = json.loads(args.targets.read_text())["targets"][args.target]
    record_sha256 = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    scanner = args.scanner.resolve()       # a bare "./scan" must not be looked up on PATH
    inputs = run_scans(scanner, args.work, record["llvm_mattr"], args.workers)
    walk, target, writes = (Scan(args.work / mode, args.workers) for mode in ("walk", "target", "writes"))
    source = [f"decoder {line}" for line in inputs["decoders"]]
    source += [f"walk-features {WALK_FEATURES}", f"wide-features {WIDE_FEATURES}",
               f"scanner-sha256 {inputs['scanner_source_sha256']}",
               f"scanner-binary-sha256 {inputs['scanner_sha256']}",
               f"words {1 << 32}", "check target-mismatches 0", "check form-mismatches 0"]
    args.output.mkdir(parents=True, exist_ok=True)
    diagram = Diagram()

    # The walk table. Its flow field must equal the flow the target scan saw: two
    # runs of the same decoders, compared as canonical diagrams.
    pac_names = {}

    def walk_leaf(value, names):
        name = value >> 10
        identifier = pac_names.setdefault(names[name - 1], len(pac_names) + 1) if name else 0
        return value & 0x3FF | identifier << 10

    walk_root = walk.join(diagram, walk_leaf)
    require(walk.join(diagram, lambda value, names: value & 15) ==
            target.join(diagram, lambda value, names: value & 15), "the walk and target scans disagree on flow")
    header = list(source) + ["layout flow:4 form:4 exclusive:2 pac-name:8"]
    header += [f"legend flow {index} {name}" for index, name in enumerate(FLOW)]
    header += [f"legend form {index} {name}" for index, name in enumerate(FORM)]
    header += [f"legend exclusive {index} {name}" for index, name in enumerate(EXCLUSIVE)]
    header += [f"legend pac-name {identifier} {name}" for name, identifier in sorted(pac_names.items(), key=lambda item: item[1])]
    require(len(pac_names) < 256, "more pointer-authentication mnemonics than the layout holds")
    header += [f"count flow {index} {walk.facts[('flow', str(index))]}" for index in range(len(FLOW))]
    header += [f"count form {index} {walk.facts[('form', str(index))]}" for index in range(len(FORM))]
    # A spread of checked operand values per form, for the core's own field readers.
    by_form = {}
    for form, word, first, second in sorted(set(walk.vectors)):
        by_form.setdefault(form, []).append((word, first, second))
    for form, rows in sorted(by_form.items()):
        step = max(1, len(rows) // 48)
        header += [f"vector {FORM[form]} {word:#x} {first:#x} {second:#x}" for word, first, second in rows[::step]]
    walk_nodes, _ = emit(args.output / "walk.table", "walk", diagram, walk_root, header)

    values = {}

    def writes_leaf(value, names):
        return values.setdefault(int(names[value], 16), len(values))

    writes_root = writes.join(diagram, writes_leaf)
    header = list(source) + ["layout value:16",
                             "note a value is a mask: bit 32 known, bit 31 NZCV, bits 30..0 x30..x0 written"]
    header += [f"legend value {identifier} {value:x}" for value, identifier in sorted(values.items(), key=lambda item: item[1])]
    writes_nodes, _ = emit(args.output / "writes.table", "writes", diagram, writes_root, header)

    features = {}

    def target_leaf(value, names):
        kind, payload = value >> 4 & 7, value >> 8
        if kind == 0:
            return STATUS.index("native")
        if kind == 1:
            return STATUS.index("privileged")
        if kind == 2:
            return STATUS.index("unknown")
        if kind == 3:
            return STATUS.index("system")
        feature = FIXED[payload] if kind == 4 else attribute(names[payload >> 1], bool(payload & 1))
        return STATUS.index("foreign") | features.setdefault(feature, len(features) + 1) << 3

    target_root = target.join(diagram, target_leaf)
    header = list(source) + [f"target {args.target}", f"target-sha256 {record_sha256}",
                             f"target-features {record['llvm_mattr']}",
                             f"target-architecture {record['architecture']}"]
    header += [f"target-feature {feature}" for feature in record["features"]]
    header += [f"target-observed-grade {record['observed']['grade']}",
               f"target-described-grade {record['described']['grade']}", "layout status:3 feature:8",
                             "note system-class words (bits 31:22 = 1101010100) are classified by the core's "
                             "EL0 allow-list, not by this table"]
    header += [f"legend status {index} {name}" for index, name in enumerate(STATUS)]
    header += [f"legend feature {identifier} {name}" for name, identifier in sorted(features.items(), key=lambda item: item[1])]
    target_nodes, _ = emit(args.output / f"{args.target}.table", f"target {args.target}", diagram, target_root, header)

    # The mnemonic LLVM prints for each word the target table calls foreign by name. Every
    # other word is a don't-care, which keeps the diagram small: the operand constraints that
    # decide whether a word is valid at all already live in the target table.
    mnemonics = {}

    def name_leaf(value, names):
        if value >> 4 & 7 != 5:
            return 0
        return mnemonics.setdefault(names[value >> 9], len(mnemonics) + 1)

    named = target.join(diagram, name_leaf)
    care = target.join(diagram, lambda value, names: int(value >> 4 & 7 == 5))
    names_root = restrict(diagram, named, care)
    require(agree(diagram, names_root, named, care), "the restricted mnemonic table differs on a foreign word")
    header = list(source) + [f"target {args.target}", f"target-sha256 {record_sha256}", "layout name:16",
                             f"note defined only for words {args.target}.table marks foreign by LLVM's mnemonic"]
    header += [f"legend name {identifier} {name}" for name, identifier in sorted(mnemonics.items(), key=lambda item: item[1])]
    names_nodes, _ = emit(args.output / f"{args.target}.names.table", f"names {args.target}", diagram, names_root, header)
    print(json.dumps(dict(walk=len(walk_nodes), writes=len(writes_nodes), target=len(target_nodes),
                          names=len(names_nodes), mnemonics=len(mnemonics), pac_names=len(pac_names),
                          features=len(features), write_values=len(values)), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
