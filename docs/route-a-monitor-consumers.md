# Exclusive-monitor consumer analysis

The original 24A446 dyld still fails the existing live-exclusive-window gate.
This change adds an analysis of consumer dependence; it does not admit that
image or change the rewrite policy.

## Two different proof obligations

`arm64_lowering.monitor_consumers.analyze` consumes the already-proved
instruction mapping, proved jump tables, declared/address-taken entries and
known data words. Entries add conservative unknown states; they never create
code evidence. The result separates two facts:

- `local_consumer_independence` asks whether a store-exclusive or event wait can
  depend on state inherited at one of those entries.
- `complete_entry_closure` also requires every possible continuation to be
  covered. Unresolved calls, computed branches, return destinations, exception
  resumption and unexplained words keep this false.

`admission_granted` is always false. The existing PACGA window checker remains
responsible for every newly established exclusive window. A fresh LDXR replaces
an inherited reservation origin; it does not mean that the new reservation is
closed.

Monitor origin and event-register origin are separate. SEVL makes the first
WFE immediate, and that WFE consumes the local event. A second WFE cannot reuse
that conclusion. A fresh LDXR does not erase an inherited event. WFET has no
admission model here. Calls reset the continuation state to unknown. A RET is
neither a monitor clear nor an invented edge to a caller. BRK/UDF/HLT retain an
exception-resumption frontier. Declared entries outside the instruction map
are explicit unknowns rather than silently discarded roots.

## Actual original dyld result

The sealed evidence binds the 1,447,088-byte original dyld with SHA-256
`ab9887ed96c9c08ad68d4c6a5c27e8289fb0c9e55ec3e134547292a1ec579608`.
The existing code proof covers 162,106 instructions and 13 proved jump tables.
The recorded exact LLVM protocol contains 40 hard failures and one SoftFail;
none becomes a decoded instruction. This run did not execute LLVM again.

There is exactly one proved monitor consumer: STXR at `0xcd48`. For the
observed declared-entry graph, reaching it requires the fresh LDXR at
`0xcd40`. A separate backward diagnostic identifies the precise unsafe
middle-entry set as `0xcd44` and `0xcd48`: entry at either could reach the
consumer without executing that LDXR. Neither is a positive declared entry.
That absence does not prove that every computed destination excludes them.

The full entry obligation remains open. In particular, the branch at `0x3220`
reads the invoke field from an input block supplied to the Objective-C
class/protocol enumeration APIs. Its two internal block producers preserve the
caller's original block; their own invoke constants do not resolve this final
branch. The analysis does not assume that pointer authentication, ordinary
calling conventions or absence of positive address metadata proves a negative
target set.

The conservative entry union also contains metadata and rejected code roots.
Its 3,455 entries outside proved code are reported as unresolved declarations,
not asserted to be 3,455 executable function entries.

## Validation and limits

Seventeen focused tests cover load dominance, a declared middle entry, a
conditional bypass, unknown callee return, event provenance across two waits,
WFET rejection, jump-table alternatives, unproved/unreachable consumers,
negative and cross-owner branches, exception resumption, and an entry wholly
outside the mapping. The actual original-image analysis took 1.58 seconds and
96,764 KiB maximum RSS. No original bytes were modified, no new code roots were
admitted, and no guest was run.

The hashes, counts, exact two-address diagnostic and independent callback
source pins are recorded in
[`evidence/route-a-original-dyld-consumers-20261129.json`](evidence/route-a-original-dyld-consumers-20261129.json).
