#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check the islands one cache file lends to another in a cache-translate output.

Run with --input-dir ORIGINAL --output-dir OUTPUT --report REPORT_JSON
--plan REAL_WORDS_PLAN_JSON.

Only stdlib; no Sosetta code. For every file the report says lent islands:

- the words written after the last nonzero input byte of its only executable
  mapping were all zero and are no longer zero, and they are exactly the
  bytes the report says its pool used (its own islands and the lent ones);
- the lent bytes the report counts are part of that.

Image edits before the tail are checked by the snapshot verifier.

For every file the report says borrowed islands, each site whose output word
is a B into a lender's executable mapping must have held, in the input, an
instruction word that the real-words plan ran on the tablet, and must reach
one of:

- a shared trampoline `str x30, [sp, #-160]! ; bl helper ; ldr x30, [sp],
  #160 ; b site+4` whose helper is word for word the plan's shared helper for
  that original word;
- a private island whose body is word for word the plan's island for that
  word, followed by `b site+4`.

Only the branch offsets differ from the plan, which placed them elsewhere.

The CodeDirectory page hashes are checked by the snapshot verifier beside the
earlier records; this script only reads the files.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

RET = 0xD65F03C0
SAVE, RESTORE = 0xF8160FFE, 0xF84A07FE  # str x30, [sp, #-160]! / ldr x30, [sp], #160


def require(condition, message):
    if not condition:
        raise ValueError(message)


def executable(data, name):
    require(data[:7] == b"dyld_v1", f"{name}: cache magic")
    offset, count = struct.unpack_from("<II", data, 0x10)
    found = []
    for row in range(count):
        address, size, fileoff, _, initprot = struct.unpack_from("<QQQII", data, offset + row * 32)
        if initprot & 4:
            found.append((address, size, fileoff))
    require(len(found) == 1, f"{name}: expected one executable mapping")
    return found[0]


def word(data, at):
    return struct.unpack_from("<I", data, at)[0]


def branch(value, at, link=False):
    if value & 0xFC000000 != (0x94000000 if link else 0x14000000):
        return None
    offset = value & 0x03FFFFFF
    return at + ((offset - (1 << 26) if offset & (1 << 25) else offset) << 2)


def helper_at(data, fileoff, name):
    words = []
    for index in range(64):
        value = word(data, fileoff + 4 * index)
        words.append(value)
        if value == RET:
            return tuple(words)
    raise ValueError(f"{name}: helper at {fileoff:#x} has no RET within 64 words")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    rows = {row["filename"]: row for row in report["subcaches"]}
    # Original word -> {form: island words} of the rows the tablet ran.
    plan = {}
    for plan_row in json.loads(args.plan.read_text())["rows"]:
        plan.setdefault(int(plan_row["word"], 16), {})[plan_row["form"]] = tuple(int(w, 16) for w in plan_row["island"])

    lenders, lent_total = {}, 0
    for name, row in sorted(rows.items()):
        if not row.get("lent_islands"):
            continue
        original = (args.input_dir / name).read_bytes()
        output = (args.output_dir / name).read_bytes()
        signature = struct.unpack_from("<Q", original, 0x28)[0]
        require(len(output) == len(original) and struct.unpack_from("<Q", output, 0x28)[0] == signature, f"{name}: layout changed")
        address, size, fileoff = executable(original, name)
        view = original[fileoff:fileoff + size]
        tail = fileoff + len(view.rstrip(b"\0"))
        # Image edits and stub rewrites lie before the tail; the pool, with this
        # file's own islands and the lent ones, is all in it.
        written = [at for at in range(tail - tail % 4, fileoff + size, 4) if original[at:at + 4] != output[at:at + 4]]
        require(all(at >= tail and original[at:at + 4] == b"\0\0\0\0" and output[at:at + 4] != b"\0\0\0\0" for at in written),
                f"{name}: a pool word overlaps the last nonzero input byte or stayed zero")
        require(4 * len(written) == row["pool_used_bytes"],
                f"{name}: {4 * len(written)} bytes written in the tail, report says the pool used {row['pool_used_bytes']}")
        require(0 < row["lent_bytes"] <= row["pool_used_bytes"], f"{name}: lent bytes out of bounds")
        lenders[name] = dict(address=address, size=size, fileoff=fileoff, output=output, tail_start=tail,
                             tail_words_written=len(written), lent_bytes=row["lent_bytes"], lent_islands=row["lent_islands"],
                             own_islands=row["sosetta_islands"])
        lent_total += row["lent_islands"]

    borrowers, borrowed_total, words_seen, forms = [], 0, {}, {}
    for name, row in sorted(rows.items()):
        if not row.get("borrowed_islands"):
            continue
        original = (args.input_dir / name).read_bytes()
        output = (args.output_dir / name).read_bytes()
        address, size, fileoff = executable(original, name)
        found = 0
        for at in range(fileoff, fileoff + size, 4):
            new = word(output, at)
            site_va = address + at - fileoff
            target = branch(new, site_va) if new != word(original, at) else None
            lender_name = next((lender_name for lender_name, lender in lenders.items()
                                if target is not None and lender["address"] <= target < lender["address"] + lender["size"]), None)
            if lender_name is None:
                continue
            lender = lenders[lender_name]
            local = target - lender["address"] + lender["fileoff"]
            require(local >= lender["tail_start"], f"{name}: site {site_va:#x} branches before {lender_name}'s zero tail")
            out, original_word = lender["output"], word(original, at)
            require(original_word in plan, f"{name}: site {site_va:#x} held {original_word:#010x}, which the tablet plan did not run")
            if word(out, local) == SAVE:
                # Shared: trampoline, then the helper it calls, as the plan's shared row.
                call = branch(word(out, local + 4), target + 4, link=True)
                require(call is not None and word(out, local + 8) == RESTORE
                        and branch(word(out, local + 12), target + 12) == site_va + 4,
                        f"{name}: site {site_va:#x} does not reach a shared trampoline that returns to it")
                require(lender["address"] <= call < lender["address"] + lender["size"], f"{name}: helper of {site_va:#x} is outside {lender_name}")
                helper = plan[original_word]["shared"][:-4]
                start = call - lender["address"] + lender["fileoff"]
                require(tuple(word(out, start + 4 * i) for i in range(len(helper))) == helper and helper[-1] == RET,
                        f"{name}: lent helper for {original_word:#010x} differs from the one the tablet ran")
                form = "shared"
            else:
                # Private: the plan's island body, then a branch back to the next instruction.
                body = plan[original_word]["island"][:-1]
                require(tuple(word(out, local + 4 * i) for i in range(len(body))) == body
                        and branch(word(out, local + 4 * len(body)), target + 4 * len(body)) == site_va + 4,
                        f"{name}: lent island for {site_va:#x} differs from the one the tablet ran or does not return")
                form = "island"
            forms[form] = forms.get(form, 0) + 1
            words_seen[original_word] = words_seen.get(original_word, 0) + 1
            found += 1
        require(found == row["borrowed_islands"], f"{name}: {found} borrowed sites found, report says {row['borrowed_islands']}")
        borrowers.append(dict(name=name, borrowed_islands=found))
        borrowed_total += found
    require(lent_total == borrowed_total, f"lent {lent_total} != borrowed {borrowed_total}")

    json.dump(dict(
        schema="sosetta-cache-lending-verification-v1",
        lenders=[dict(name=name, **{k: v for k, v in lender.items() if k not in ("output", "address", "fileoff", "size", "tail_start")},
                      executable_mapping=f"{lender['address']:#x}+{lender['size']:#x}") for name, lender in lenders.items()],
        borrowers=borrowers, islands_lent=lent_total,
        islands_by_form=dict(sorted(forms.items())),
        original_words={f"{w:#010x}": n for w, n in sorted(words_seen.items())},
        plan_sha256=hashlib.sha256(args.plan.read_bytes()).hexdigest(),
        verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        translation_report_sha256=hashlib.sha256(args.report.read_bytes()).hexdigest()),
        sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
