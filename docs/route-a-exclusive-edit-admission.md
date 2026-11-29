# Exclusive state and exact userland edits

The standalone and shared-cache converters now check the exclusive/event
effects of their actual instruction edits before deciding whether an original
live reservation is a conversion blocker. This admits the original 24A446
`dyld` without changing its cached `getpid` implementation or assuming that an
unknown callback clears the monitor.

This is a certificate for one owner's instruction changes under the existing,
explicit plain-pointer compatibility ABI. It does not prove arbitrary
computed branch targets, authenticate pointers, qualify an unexamined callee,
or prove the incoming state of an independently converted owner.

## The concrete problem

The original `getpid` at file address `0xcd00` can return with a live
load-exclusive reservation. At `0xcd40` it executes `LDXR`; its nonzero branch
returns through the ordinary `RET` at `0xcd4c`. The source does not clear that
reservation. The earlier diagnostic and consumer-entry work correctly kept
this fact visible, and did not close the graph by treating a C ABI return as
`CLREX`.

The admission error was requiring that original state to become closed even
when the proposed conversion introduced no different monitor or memory
effect. The actual `dyld` edits include no PACGA SVC and no authenticated load.
Its `LDXR`, `CBNZ`, `STXR`, and ordinary `RET` at `0xcd40..0xcd4c` are unchanged.
The return's diagnostic therefore remains in the report, while the exact edit
certificate can qualify the changes independently of callback completeness.

## Checked effects

`instructions.monitor_effect` requires the plain-pointer ABI, recognizes a
supported source encoding, and checks the exact replacement returned by the
production lowering. It rejects an arbitrary proposed replacement even when
the image contains no PACGA.

| Edit | Required effect check |
| --- | --- |
| Unchanged instruction | Preserve its original effects; do not infer a reset. |
| Supported pointer sign/auth/strip to NOP | No added memory, monitor, or exception operation under the explicit raw-pointer contract. |
| Authenticated branch/call/return to its ordinary form | Same target, link update, and original branch type. |
| Supported authenticated load to LDR/LDUR | Same 64-bit read, base, destination, offset, writeback, and tag-check selection, decoded independently on the ordinary side. The existing load's possible effects are retained. |
| PACGA to the QARMA5 SVC | A new exception-return effect; retain the existing conservative reservation and escape rejection. |

The scope is the original PAuth instruction families on the non-PAuth target.
Later GCS/PAuth-LR extensions are not implicitly covered. Privileged returns,
unsupported load offsets, constrained-unpredictable overlap, removal of
`WFE`/exclusive instructions, and unmodeled edits remain rejected.

`pacga.exclusive_edit_admission` consumes the exact proven edit tuples. Both
production adapters use it after collecting edits. It keeps
`exclusive_analysis` unchanged, records all original live-state escapes, and
sets these boundaries explicitly:

```text
scope = this-owner-instruction-delta-under-plain-pointer-ABI
monitor_or_event_reset_assumed = false
computed_target_closure_claimed = false
inter_owner_entry_state_proven = false
```

If any edit introduces a PACGA exception, the existing unsupported escapes and
live PACGA intervals still block admission. An owner with such an edit is not
qualified merely because another owner received a neutral-edit certificate.
The native QARMA5 implementation, descriptor and saved-state ABI are unchanged.

## Composition across the supplied owners

A local neutral-edit certificate does not by itself qualify a caller/callee
combination. For example, owner A may execute LDXR, call owner B, and then
execute STXR. If B converts PACGA to SVC, the newly introduced exception can
change A's live reservation even when B contains no local exclusive load.

The supplied-domain gate therefore composes every code-bearing cache image
and island. If any owner introduces a PACGA SVC, unresolved live-state escapes
anywhere in that supplied set reject admission. The final rewrite validator
recomputes this decision, binds it to the actual edit arrays and original job
receipts, and rejects partial or --only proofs. Tree enumeration/read errors
and failed workers also prevent a partial output file list from being
published. Selector-pool instruction ranges now participate in the real
global proof entry, coverage and ordering.

The [follow-up receipt](evidence/route-a-exclusive-domain-admission-20261129.json)
records 80 focused checks and the independent review. The native PACGA ABI and
the original local exclusive analysis remain unchanged.

A cache and a standalone tree are still separate supplied domains. A complete
root must additionally compose the cache, dyld, independent Mach-O files and
retained ordinary code. These changes do not claim whole-process closure,
qualify omitted code, or supply an interprocedural proof for an unresolved
call. The original all-neutral dyld result below remains a separate result.

## Actual original dyld result

The original 1,447,088-byte `dyld` has SHA-256
`ab9887ed96c9c08ad68d4c6a5c27e8289fb0c9e55ec3e134547292a1ec579608`.
The production conversion and independent code-page check completed with
5,385 instruction edits: 2,437 preserve branch/monitor effects and 2,948 add no
memory/monitor operation. It retains the live return diagnostic at `0xcd4c`.

The output is ordinary ARM64 subtype 0, remains 1,447,088 bytes, and has SHA-256
`bbd9143c6cf8dd0c55efd1df6e17d7da31aa0001412c5b378ff0035cbdb56d4c`.
Its cdhash is `ba62a408cfa8b123e95038f5e31d955019546e06`. The converter checked
the original identity against the supplied original Apple trust caches and
did not override platform or hardened-runtime flags.

This run binds the previously qualified native SHA-256 `228e7745ae7ac48db2f0184db5353e7d1a9ec3edf72e457fba76bceecb2a63c5`.
It is not a claim about a later kernel link. There was no guest execution and
no installation of a new owner trust bundle. The output still contains
236 FEAT_S1POE2 instructions: 120 TCHANGEB and 116 TCHANGEF. Target ISA and
feature-dispatch execution remain unqualified. Conversion success does not
mean the complete Apple userspace has booted.

## Verification and preserved failures

Fifteen new tests exercise both production adapters, live ordinary and
authenticated returns, unknown callbacks, actual PACGA rejection, branch
register forms, load addressing/writeback boundaries, and malformed edits.
The original ten instruction tests and thirteen pipeline tests also pass.

The first run of the 24 existing PACGA tests preserved one failure: an old
test expected a plain `LDAXR; RET` sequence with no edits to be rejected.
That expectation was replaced by a positive check that the exact bytes remain
unchanged, the live-return diagnostic remains present, and no monitor reset
is assumed. The corrected test passes; the other 23 tests passed in the
initial run. All existing actual PACGA/live-call rejection cases remain.
The initial failed receipt is retained alongside the follow-up receipt.

A separate real-input negative changes only the in-memory instruction at
`0xcd44` from CBNZ to PACGA. The production converter rejects that live interval.
The original file is never modified. Input hashes are checked before and after
the successful conversion and test stages. Machine-readable evidence is in
[`evidence/route-a-original-dyld-edits-20261129.json`](evidence/route-a-original-dyld-edits-20261129.json).

## Architectural references

- [Arm DDI0596 A64 ISA, 2025-03](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85): LDRAA/LDRAB, LDR immediate, LDUR, and the original BR/BLR/RET forms. The authenticated load authenticates the base before its ordinary 64-bit memory operation; the raw-pointer ABI is a separate required premise.
- [Arm 110478 synchronization guide](https://documentation-service.arm.com/static/68c223238a337a2bc6645c0a), sections 3.2.4 and 4.1–4.2: exception return and the exclusive monitor, plus monitor/event interaction with WFE. No ordinary return or unknown call is treated as a monitor reset.

## Full-owner memory preparation

The [copy-elision receipts](evidence/route-a-cache-copy-elision-20261129/handoff.json) record two storage-lifetime changes: committing a completed tentative CFG walk no longer creates an intermediate dictionary, and each slide-target list is released after its NumPy copy. Eight new checks and fourteen exact old/new comparisons preserve results, insertion order, external edges, arrays and errors. The complete owner, roots and rejection rules are unchanged. These small observations do not establish peak RSS for a complete original cache; that requires the separate actual run.
