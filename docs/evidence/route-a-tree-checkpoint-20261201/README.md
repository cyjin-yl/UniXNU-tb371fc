# Route A whole-root restart qualification — 2026-12-01

The whole-root rewriter can now reuse completed per-image work after an
interruption. A restart writes a new output tree and rechecks source identity,
conversion policy, decoder records, signatures, trust attributes and the current
cross-owner conversion domain.

The code baseline is main `5f9c491be30b12932f193ee7e10ccfebf5b4ceaf`.
The three qualified implementation/test files are identified in
[qualified-sources.json](qualified-sources.json); their bytes were rechecked after
the functional tests and are unchanged in the publication.

## Actual results

| Check | Result |
| --- | --- |
| New recovery integration suite | 12 passed |
| Existing whole-root PACGA/composition suite | 13 passed |
| Existing single-image CFG/signing/CLI suite | 13 passed |
| Existing original trust-input suite | 2 passed |
| Combined targeted execution | **40 passed, zero skipped, 217.751 seconds** |
| Repository content | **594 pinned source/license entries passed** |
| Structured catalog | **13 areas passed** |
| Whitespace check | `git diff --check` passed |
| Independent static review | Passed; reviewer did not execute these tests |

The environment reports Python 3.13.5, Capstone 5.0.6 (native API 5.0.1280) and
NumPy 2.2.4, satisfying the repository's Route A requirements.

The restart tests use the real converter and signed authored Mach-O fixtures.
They include a real worker-pool initial pass; interruption after one committed
image; exact reuse without re-running CFG; changed-source recomputation; hard-link
paths; corrupt outputs/checkpoints; changed rules, trust inputs and signing
policy; symlinks; existing-destination preservation; and a cached PACGA callee
combined with a newly discovered live-monitor caller. The last case still
rejects the combined domain and emits no composition file list.

## Original records and failed attempts

- [targeted-tests.log](targeted-tests.log) is the original successful 40-test
  output; [targeted-tests.stdout](targeted-tests.stdout) retains the batch totals.
- [targeted-run.json](targeted-run.json) remains failed **overall**. After the
  successful tests, its first repository-content check hit the initial
  60-second timeout. That does not change the test outcome into a failure or
  the entire runner into a success.
- [initial-base-check.json](initial-base-check.json) preserves an earlier stop
  before any edits/tests: main advanced from `3c91cfa` to `5f9c491` during clone.
  The changed upstream commit merged #53; the tree rewriter itself was unchanged.
- [first-content-gate.json](first-content-gate.json) and its
  [diagnostic](first-content-gate.stderr) preserve the completed check which
  identified the two intentionally changed pinned vendor entries.
- [source-adaptation.json](source-adaptation.json) records those exact old/new
  entries and the two newly authored files. The other **590 existing entries**
  remain unchanged. The original upstream zeta manifest, revision and licenses
  are retained.
- [content-gate.json](content-gate.json) is the separate successful final check,
  including six actual zero-exit/reaped clients. It rechecks the same three
  qualified source hashes and does **not** rerun or relabel the semantic tests.
- [repository.log](repository.log), [catalog.log](catalog.log),
  [tools-and-qualified-sources.json](tools-and-qualified-sources.json) and
  [peer-review.json](peer-review.json) retain their original output.

The final evidence summary was added after that content check. Its publication
does not modify the tested implementation, test suite or the qualified source
manifest.

## Scope and reproduction

See [the automation guide](../../ROUTE_A_AUTOMATION.md) for complete first-run and
restart commands. The targeted regression command is:

```sh
PYTHONPATH=tests:scripts python -B -m unittest -v \
  test_route_a_tree_checkpoint \
  test_route_a_userland_tree \
  test_route_a_pipeline \
  test_route_a_trust_inputs
```

Checkpoints are trusted local build state, not authenticated third-party proofs.
This qualification does not read an original Apple payload, execute a guest,
contact the tablet, qualify a full shared-cache collection, measure whole-system
performance, or establish an iPadOS/macOS boot. Per-image retained ISA requirements
remain visible, and OS, target-ISA and hardware verification flags remain false.
