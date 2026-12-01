# Route A userland batch automation and restart

The whole-root driver already discovers supported thin arm64e userland images,
groups their hard links, runs the real CFG rewriter in parallel, checks original
trust-cache membership, recalculates code-page hashes and emits a composition
file list. Per-image checkpoints now preserve completed work when a batch is
interrupted. A restart always writes a **new** output directory.

This is automation of offline conversion. A successful batch does not establish
Cortex-A77 ISA compatibility, original Apple userspace execution, physical XNU
boot or an iPadOS/macOS desktop.

## Run and restart

Use the project's Python environment with the pinned Route A dependencies. The
input root must be a stable read-only tree outside the output directory. Supply
the original matching trust cache; the tool accepts the explicit `trst` and
`trcs` IM4P types.

```sh
python scripts/route_a_zeta/rewrite-zeta-userland-tree.py \
  --root /work/input/rootfs \
  --apple-trust-cache /work/input/original.trustcache.im4p \
  --output /work/route-a-pass01/images \
  --report /work/route-a-pass01/report.json \
  --file-list /work/route-a-pass01/files.json \
  --jobs 2
```

If the process stops, run the same conversion contract against new destinations:

```sh
python scripts/route_a_zeta/rewrite-zeta-userland-tree.py \
  --root /work/input/rootfs \
  --apple-trust-cache /work/input/original.trustcache.im4p \
  --resume-from /work/route-a-pass01/images \
  --output /work/route-a-pass02/images \
  --report /work/route-a-pass02/report.json \
  --file-list /work/route-a-pass02/files.json \
  --jobs 2
```

The first attempt can lack an aggregate report. Its completed per-image
checkpoints are sufficient for a restart. A binary without a committed
checkpoint is recomputed; a temporary or truncated record is never promoted
into a success. The first attempt is read-only during recovery.

PACGA remains rejected by default. Selecting the separate software ABI still
requires both `--pacga-policy qarma5-svc-v1` and
`--pacga-kernel /absolute/path/to/matching-kernel`, on both attempts.
Restart does not infer that selection from a previous output.

## What is reusable

Each output contains a private `.route-a-checkpoints/` directory. It holds a
run binding and one checksum-protected JSON record for each completed hard-link
group. Output binaries remain at their ordinary root-relative paths.

The binding covers the conversion and CFG sources, standalone parser and signer,
checkpoint implementation, decoder identities, Python version and executable
bytes, actual Capstone/NumPy package files, ordered trust inputs, signing options
and complete selected PACGA runtime binding. The package inventory is shared with
the standalone batch entry point: system packages without a wheel RECORD,
bounded directory-symlink traversal and wheel libraries outside the import root
remain covered. A same-version package or interpreter rebuild changes the binding.
A different
binding rejects `--resume-from` before creating output; start a fresh batch for a
new rule set, toolchain, runtime or trust-input set.
Older checkpoints with version-only dependency records cannot be resumed by
this stronger contract; their original outputs and records remain untouched.
The [dependency-identity follow-up](evidence/route-a-tree-checkpoint-identity-20261201.json)
records the source extraction, regression results and same-version change check.

For a candidate with the same paths and current source bytes/metadata, recovery:

1. Reads a complete checkpoint and checks its payload checksum and run binding.
2. Recomputes the current original file's SHA-256 and independently verifies its
   CodeDirectory pages.
3. Reads the previous output as a regular file, rejects symlinks and path escapes,
   checks its length and SHA-256, and independently verifies its ordinary-arm64
   geometry, code pages and cdhash.
4. Rechecks original trust membership and all inherited entry attributes.
5. Publishes the verified bytes and a new checkpoint under the new output.

A changed source is processed by the real rewriter again. Missing checkpoints
are ordinary fresh work. Corrupt checkpoints or outputs become explicit failures
and prevent publication of a composition file list.

These records are trusted local build state, **not** authenticated attestations
from an untrusted third party. Payload checksums detect inconsistency; they are
not a signature or a substitute for reviewing the converter.

## Completion remains a whole-domain decision

Every attempt discovers the current candidate set again. A reused image never
makes the new conversion domain automatically complete. The existing exclusive
reservation / PACGA SVC composition check runs over all current successful
images, including the mix of reused and newly analyzed owners.

Any rejected image or domain prevents the final composition file list. The JSON
report keeps failures and reports separate `reused_images` and
`analyzed_images` counts. Per-image retained ISA requirements remain visible.
`hardware_tested`, `target_isa_audited` and `os_boot_verified` remain false.

The discovery scope is still supported thin arm64e file types under the supplied
root. Shared-cache collections use their separate complete-set proof and rewrite
pipeline. Files outside that scope, omitted external owners, dynamic/JIT code,
loader/pager integration and target ISA dispatch are not qualified by this batch.

## Important instruction and fixup distinctions

Ordinary PAuth conversion uses an explicit plain-pointer ABI. It does not preserve
PAC authentication. PACGA's opt-in QARMA/SVC ABI is a separate runtime contract;
ordinary PAC/AUT lowering does not imply that all PAuth operations become NOPs.

The known FEAT_S1POE2 TCHANGE sites are decoded for CFG analysis and retained in
the output. They have not been replaced by A77 instructions. Their non-TPRO
dispatch remains separate work.

Authenticated chained fixups are encoded relocation records. The pager and
loader must decode the supported formats and produce correct ordinary pointers;
blindly masking high bits is not the implementation contract. See
[the plain-auth patch](ROUTE_A_PLAIN_AUTH_PATCH.md) and
[the main Route A description](ROUTE_A.md).

## Verification

The regression suite uses signed, authored Mach-O fixtures and the production
rewriter. It covers interruption after a completed image, a real worker-pool
initial pass, hard-link grouping, changed-input recomputation, changed-rule /
trust / signing rejection, same-version package and interpreter byte changes,
damaged outputs and checkpoints, missing checkpoints,
symlink rejection, destination preservation, and mixed reused/new owner
composition rejection.

```sh
PYTHONPATH=tests:scripts python -B -m unittest -v \
  test_route_a_tree_checkpoint \
  test_route_a_userland_tree \
  test_route_a_pipeline \
  test_route_a_trust_inputs
```

These fixture results measure recovery and conversion correctness. They do not
measure a complete Apple root or shared-cache run, or whole-system performance.
