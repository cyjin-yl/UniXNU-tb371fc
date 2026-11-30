# Owned PACGA EL0 return observer

These tools observe the existing, signed 54-case owned PID 1 program on the
Route A TB371FC QEMU machine. They do not change the guest kernel or program.
They are a separate version from the earlier frozen observer and sealer; those
earlier rejected receipts remain rejected.

## Sealed owned-program replay on 2026-11-30

The fresh boot006 replay executed source 9f7999a and passed the version-4
owned-program return proof. Its production kernel, QEMU binary, signed
54-case program and read-only UFS root were unchanged from the earlier runs.

- [Runtime and lifecycle record](../../docs/evidence/route-a-pacga-el0-policy-runtime-20261130.json)
- [Complete version-4 proof](../../docs/evidence/route-a-pacga-el0-policy-proof-20261130.json)
- [Complete derived-negative results](../../docs/evidence/route-a-pacga-el0-policy-negatives-20261130.json)

| Observation | Actual result |
| --- | --- |
| PACGA cases | 54 complete |
| Ordinary syscall chains | 12 complete; all 12 observed preservation flags were zero |
| PACGA endpoint provenance | 53 actual post core packets; 1 first-FIQ raw saved EL0 state |
| Interposed EL0 FIQ returns | 1 complete chain, in case 45 (source-fp) |
| FIQ policy | Actual TPIDR_EL0 was zero; common and final post x18 were zero |
| FIQ FAR sanitization | Entry FAR 0x16f47fe60 became exactly zero; the other 288 bytes were unchanged |
| Continued PID 1 execution | 23 post-battery heartbeats |
| Derived semantic faults | All 16 rejected: 10 ordinary/PACGA faults and 6 from the real FIQ chain |

The guest ran for 294.946865 seconds inside its 300-second budget, exited
with code 0 and was reaped. The driver observed no guard stop or remaining
owned processes. The preflight froze 387 inputs, including all 341 actual
script files; the executed source inventory had 589 source/license entries.
The two focused suites had 28 passing unittest methods. Preserve-flag-one
behavior is covered by offline fixtures, not by this guest's runtime paths.

The general adapter still reports failed / debugger-snapshot-incomplete,
with os_boot_verified=false and adapter exit 1. The specialized owned-return
sealer reports success. This does not establish original Apple
launchd/dyld/shared-cache execution or physical XNU boot, and it does not
supply an independent numeric signature oracle.

The actual run container was unixnu-route-a-triline-ssd-run-008 in CT102,
with /work/continuation-20261127-triline-unixnu bound from
/tank/hot/unixnu-triline/unixnu-triline-20261127-008/work. The separate
qemu-tb371fc-dev container held the development worktree. The runtime record
includes the complete scope paths and artifact hashes for reproduction.

## Why the final-return observations are needed

The C syscall return helper leaves x18 in its saved frame. The linked XNU
assembly applies its platform policy afterwards. Ordinary returns use bit 48
of TPIDR_EL0; a handled PACGA uses a consumed one-shot marker. The verifier
therefore binds three instruction locations in the exact linked 60-byte gate:

- Before the marker load, it reads the actual saved frame.
- At the TBZ after MRS TPIDR_EL0, it reads raw x1 and the already cleared x18.
- At the common return point, it reads the consumed marker and actual x18.

All observations must have the same frame, kernel thread, stopped CPU thread,
user PC/SP/ESR and invocation indices. The 296 frame bytes must match apart
from the consumed marker. The frozen EL0 entry puts the PCB in SP_EL0 and
executes MSR SPSel,#0. Its exact linked 44-byte prefix is checked both in the
input image and in a live read at each pre-consumption stop. The return gate
must therefore be in EL1t/SP0 (mode 4); EL1h, EL0 and EL2 are rejected. IRQ and
FIQ must be masked at these assembly points.
Ordinary returns require their entry and helper frames to have no PACGA marker.
PACGA returns require the exact successful marker, the byte-bound EL0 branch,
a completed pre/common observation and matching final user GPRs. Unknown
policy observations fail closed.

The raw stopped PC for PACGA is the SVC's next instruction. The existing probe
then executes its verified direct B before the final EL0 snapshot. The two
addresses are checked separately.

## Inputs and invocation

Run inside the existing developer container with its prepared original inputs
and toolchain. The observer uses the shared fileset adapter's CLI. Add
`--observer-input-pins pins.json`. That file has schema
`route-a-pacga-el0-inputs-v2`, the exact `apfs_mountroot_va`, and five roles:
`kernel`, `native`, `owned_init`, `probe_build`, `probe_spec`.
Each role contains an absolute `path` and its fixed `sha256`.

The owned program, build report and specification remain the explicitly pinned
54-case inputs. A different linked return gate is rejected instead of silently
reusing its address offsets.

For the bounded native replay, use the adapter's existing options:

```text
python -B scripts/route_a_pacga_el0/observe.py
  --machine tb371fc --tb371fc-native-devices
  --tb371fc-memory-profile 896m --clock-mode instruction-4ns
  --userspace-window --timeout 300
  --kernel KERNEL --loaded-image LOADED_IMAGE --loader-report LOADER_REPORT
  --seed-file SEED --ufs-lun0 READ_ONLY_OWNED_ROOT
  --trust-cache TRUST_CACHE --owner-root-manifest OWNER_MANIFEST
  --clang CLANG --linker LINKER --objcopy OBJCOPY --qemu QEMU
  --command-line="-v serial=3 debug=0x14e rd=ufs0 native-ufs-apfs-root=1 launchdsuffix=release offline-apfs-load=1 armcpu-skip-gic=1"
  --observer-input-pins PINS --output NEW_RUN_DIRECTORY
```

Before starting, freeze the complete invocation and a preflight JSON containing
`files` rows (`path`, `bytes`, `sha256`) for every actual input, tool,
observer, verifier and imported source. Roles used by the verifier include
`kernel`, `native`, `owned_init`, `probe_build`, `probe_spec`,
`loaded_image`, `loader_report`, `seed`, `root_image`, `trust_cache`,
`owner_manifest`, `qemu`, `adapter`, `observer`, `sealer` and `pin_file`.
The `sealer` row names this version's `verify.py`.
Include the entire actual `scripts` tree, especially `watch.py`,
`x18_return.py` and `negative.py`, plus the test source and source manifest.
Recheck every row immediately before execution. Preserve the preflight hash,
actual adapter/QEMU argv, raw logs and child-process lifecycle.

The verifier rechecks all frozen rows after execution:

```sh
python -B scripts/route_a_pacga_el0/verify.py \
  --preflight preflight.json --preflight-sha256 PREFLIGHT_SHA256 \
  --run NEW_RUN_DIRECTORY --output NEW_PROOF_JSON
```

Its success applies to the owned program's return transitions. The general
adapter's `failed / debugger-snapshot-incomplete` and
`os_boot_verified=false` remain unchanged, and original Apple userspace and
physical XNU boot are outside this result.

## Verification of the verifier

```sh
PYTHONPATH=tests python -B -m unittest test_route_a_x18_return test_route_a_fiq_return -v
python -B scripts/route_a_pacga_el0/negative.py \
  --preflight preflight.json --run NEW_RUN_DIRECTORY --output NEW_NEGATIVES_JSON
```

The negative runner first requires the actual 54 PACGA and 12 ordinary chains
to pass, then mutates independent in-memory copies of the real trace. It
re-encodes the raw replies, projections and hashes together. Wrong x18,
missing flags, non-x18 frame mismatches, frame/SP mixing, repeated phases and
marker leaks must be rejected. It never rewrites the original trace.

To demonstrate that earlier traces lack the necessary policy evidence, pass
`--legacy-missing-gate` with their original preflight and run directory. This
expects rejection and does not qualify that older run.

The proof records the observed ordinary preservation-flag distribution.
A source-level or fixture test for flag=1 is not a runtime observation of that
branch when the actual owned process only exercises flag=0.

## Preserved run identities

[The independent failure record](../../docs/evidence/route-a-x18-observer-failures-20261130.json)
binds the following failed runs to their unchanged raw files and lifecycle.
None has a passing whole-run proof.

| Run | Executed source | Completed PACGA cases | Whole-run stopping point |
| --- | --- | ---: | --- |
| boot003 | 415d4ac | 0 | The observer required EL1h, while all three actual return gates were EL1t/SP0. |
| boot004 | 24917ad | 38 | Case 38 returned through the PACGA gate, then an EL0 FIQ intervened before the post snapshot; its return policy was not observed. |
| boot005 | 2580bbd | 26 | The first FIQ entry was captured; the old frame comparison rejected the production prologue sanitizing saved FAR to zero. |

boot003's later three-snapshot matcher regression is an offline check of the
mode fix. It does not create its missing completed receipt. boot004's case 38
has a successful primary gate observation, followed by a failed final state
comparison; that incomplete case is not included in its 38 completed cases.
All three guests exited with code 0, were reaped and left no owned processes.
Their general adapter status and complete sealer results remain failed.

The earlier boot002 full-state predicate rejection remains separately recorded
in [the integration runtime record](../../docs/evidence/route-a-integrated-userspace-runtime-20261130.json).
New observer versions require new run directories and new input freezes.

## Preserved observer mode failure

The first policy-observer run used an incorrect EL1h (mode 5) predicate.
It failed closed on the first ordinary return even though all three gate
addresses were observed. The raw saved frames matched the pending syscall;
all three actual kernel CPSRs selected EL1t (mode 4). No completed receipt
was emitted and that run remains rejected.

The corrected observer and verifier require exactly the source-bound mode 4.
For an offline matcher regression against the original three unmatched raw
snapshots, use:

```sh
python -B scripts/route_a_pacga_el0/negative.py \
  --preflight FAILED_PREFLIGHT --run FAILED_RUN --output NEW_REGRESSION_JSON \
  --matcher-regression
```

This reads and validates the old raw packets and tests the corrected matcher.
It never fabricates the missing completed receipt, changes the original run
or qualifies that run as a passing runtime proof. A fresh run is required.

## Bounded asynchronous FIQ window (proof schema v4)

The next preserved run reached 38 completed PACGA cases. In case 38, the
PACGA gate restored x18 correctly, then QEMU's actual exception log recorded
an EL0 FIQ between ERET and the probe's direct B. The final post snapshot had
x18 cleared. That run remains rejected: it did not observe the intervening
FIQ return's preservation flag.

The new observer leaves a bounded window open after the successful PACGA
common-return point. It installs the unique FIQ handler observation point
and rejecting EL0 synchronous, IRQ and SError entry guards while IRQ/FIQ are
still masked. It changes no kernel code, TPIDR flag, interrupt mask or clock.

The FIQ point is exactly four bytes after `_fleh_fiq`: its first
`MRS x22, TPIDR_EL1` has executed, and no handler memory write has occurred.
The preceding EL0 FIQ vector and complete spill dispatcher are separately
bound by unique symbols, executable ranges and exact linked hashes.
At this point x0 and x21 must equal the original user PCB, and actual x22
must equal the kernel thread recorded at the PACGA gate. SP is the CPU
interrupt stack and is not required to equal that PCB.

With no FIQ, the architectural PACGA endpoint is the actual post core packet.
With FIQ, it is the first handler entry's original 296-byte saved EL0 state.
The endpoint's provenance and raw-state hash are explicit in the proof; the
observer never represents a saved-state projection as a raw core packet.
Every non-destination GPR, SP and CPSR remains checked, and rd=18's result is
taken from this same first endpoint.

Each of at most four FIQ entries must have a complete, ordered
pre/policy/common return. The bound C interrupt prologue clears saved FAR
for an EL0 entry. Its exact caller, conditional and store bytes are checked,
including both direct call targets. The first gate frame must equal the
original entry's 296 raw bytes with only offsets 280 through 287 set to zero.
All other 288 bytes must remain identical; the three gate frames then match
all 296 bytes, including the zero marker. The proof preserves the original
entry FAR and records the bound zeroing instruction and final zero value.
The actual TPIDR bit 48 alone selects
that return's expected x18. Every other GPR, SP and CPSR must remain equal
through the next real endpoint, and the final post packet must equal the
last chain output. An endpoint PC can only be the SVC return address or the
verified direct-B target, without moving backwards. All stop boundaries
must be strictly increasing.

Missing entry, phase, flag or guard evidence, another exception class,
cross-frame/thread mixing, duplicate timing or an excessive chain rejects.
All installed observation points, including the EL0 post and rejecting
guards, preserve an already obtained single-step stop before continuing.

The two focused suites above contain 28 unittest methods. Their subtests are
targeted packet variants, not additional guest runs or runtime coverage.

The derived negative runner retains its ten ordinary/PACGA faults. If the
new actual run has a FIQ chain, it also derives faults from that real chain
and reports their number. If no interposed EL0 FIQ occurs, the proof reports
zero runtime FIQ returns; fixture coverage is not promoted to guest coverage.

## Preserved FIQ FAR mismatch

boot005 used source 2580bbd and reached 26 completed PACGA cases. Its first
interposed EL0 FIQ was recorded at the bound handler entry. The following
gate had the same PCB, kernel thread, all GPRs, SP, PC, CPSR, ESR and marker,
but FAR changed from 0x16fdb1e60 to zero. The old full-frame predicate rejected
that transition; policy, common and post observations were not completed.

The actual linked sleh source explicitly sanitizes FAR in its user-mode
interrupt prologue. Version 4 binds that exact production path and admits
only this fixed zeroing transformation. It does not ignore FAR, rewrite the
original entry bytes, or qualify boot005 retroactively.

The raw-only regression for that preserved entry and rejected first gate is:

```sh
python -B scripts/route_a_pacga_el0/negative.py --far-regression \
  --preflight FAILED_PREFLIGHT --run FAILED_RUN --output NEW_REGRESSION_JSON
```

A passing regression identifies the source-defined transformation only. It
does not invent the missing policy/common/post evidence or pass the old run.
