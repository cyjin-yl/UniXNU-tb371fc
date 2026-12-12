# Owned Darwin PID1 Sosetta input

This is a new self-owned static Mach-O input for the existing TB371FC XNU
and UFS/APFS boot path. The original `route_a_userspace_init/route_a_init.S`
and its historical builder remain unchanged. This program uses real Darwin
`open`, `write`, `getpid` and `select`; it contains no test SVC, EL1 harness,
signal handler, or substitute implementation of the production exception path.

## Build without running a guest

```sh
python3 scripts/route_a_sosetta_userspace/build.py \
  --clang clang-21 --output /absolute/new/directory
```

The output directory must be new and outside the repository. The builder reuses
the existing relocation-free static Mach-O writer and independent CodeDirectory
verifier. It additionally checks the emitted DIT/SSBS/CFINV words, rejects the
historical `DAIFSet`/`SSBS` opcode confusion and test-specific SVCs, and confirms
that changed code, padding and signature hashes fail verification. The higher
assembler ISA enables the deliberate test instruction mnemonics. Whether each
instruction runs natively or through Sosetta depends on the recorded CPU features;
SSBS, for example, may execute natively on some cores. Static checks cannot
identify the executed exception path.

The result contains `launchd`, the input object, compiler output and `report.json`.
`build_verified=true` establishes only assembly and static checks. All guest,
full XNU, Apple userspace and physical-device execution fields remain false.
The existing ad-hoc owner identifier is retained; the changed cdhash requires
the normal new test root/trust/manifest preparation. No trust or root policy is
changed by this builder. Its iOS Mach-O platform matches the existing owned-root
candidate, so this input is not a macOS Apple-userspace qualification.

## Intended full XNU experiment

The 18 comparisons cover fresh DIT/SSBS state, immediate and register writes,
independence of the two bits, successful real `select` return, preservation of
both bits after that wait, the NZCV result of `CFINV`, and cleanup to zero.
The fresh-zero comparisons require the configured initial user/thread state to
be zero. To qualify the production handler, use a recorded CPU model lacking
the relevant features and capture its genuine exception/FFI path; roundtrip
success on a CPU with those features establishes behavior only. `CFINV` is an
undef sample only when the selected CPU lacks FlagM.
The select timeout is one second; EINTR retries the actual wait. There is no
synthetic TPIDR switch. After success the original five-second PID1 heartbeat
continues. No fork, exec, SMP or alignment-fault claim is made.

Expected console order, **not an execution result**:

```text
ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001
ROUTE_A_SOSETTA_EL0_BEGIN checks=18
ROUTE_A_SOSETTA_SELECT_BEGIN
ROUTE_A_SOSETTA_SELECT_RETURN
ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x0000000000000012
ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001
```

A failed comparison reports its check number plus actual and expected values,
then parks PID1 without printing `COMPLETED`. Check 0 rejects a non-PID1 run;
checks 1–12 cover state reads/writes, 13 the select return, 14–15 state after
select, 16 CFINV, and 17–18 cleanup. Check 19 is an internal count guard.
If a foreign instruction is not handled, the absence of later markers is a
failed/incomplete run, not a skipped pass. A complete live report must bind the
actual kernel/runtime, CPU model, root, program hash, console log and exit state.
Seeing `SELECT_RETURN` alone cannot establish that all remaining checks passed
or prove a particular scheduling/context-switch path.

The next real experiment should run this input through the existing production
XNU exception path. Assembly and a signed page do not demonstrate that execution.


## Read a bounded owned transcript without running it

The adjacent verify_transcript.py consumes the original init.o, launchd,
builder report.json, and a supplied serial file. It does not start QEMU,
connect to a debugger, change a root or trust cache, or execute the program.

BUILD_DIR must refer to an existing output of the builder above; SERIAL_FILE
must identify the original observation being reviewed. The output must be a new
file outside this repository:

```sh
python3 -B scripts/route_a_sosetta_userspace/verify_transcript.py \
  --object "$BUILD_DIR/init.o" \
  --program "$BUILD_DIR/launchd" \
  --build-report "$BUILD_DIR/report.json" \
  --serial "$SERIAL_FILE" \
  --output "$NEW_OBSERVATION_JSON"
```

The verifier checks the current public assembly/builder/static-writer/verifier
identities against the build declaration. It reruns the existing object parser,
instruction audit, static Mach-O writer and independent page-seal verifier on
those data bytes, and requires the twelve protocol literals emitted by this
source to occur once in the object payload. It neither reruns the assembler nor
independently rechecks the recorded compiler binary. A matching source hash in a
build declaration is not independent proof of that compilation.

Protocol admission is deliberately local to this owned source: exact PID 1
start, BEGIN checks=18, SELECT_BEGIN, SELECT_RETURN, the canonical
sixteen-digit hexadecimal completion count 0x0000000000000012, and at least
one subsequent PID 1 heartbeat, in that order. Fixed markers cannot repeat;
additional canonical heartbeats may repeat. A single nonzero, canonical
console_open_errno immediately after PID 1 start is allowed because the real
source can continue on inherited stdout; this fallback is recorded, not hidden.
A failed check, select/getpid failure, unknown owned marker, quoted or prefixed
marker, reordered phase, noncanonical number, duplicate start/completion,
missing heartbeat or truncated final line rejects the transcript. The count is
the program's reported aggregate, not eighteen independently observed traps.

The physical line delimiter is LF; one terminal CR is permitted for transport,
while embedded CR, NUL and other control bytes in owned records are rejected.
Unrelated lines are opaque and never echoed. The 16 MiB serial limit and
256-record bound produce at most 128 KiB of JSON. Each selected record carries
its one-based physical LF line, zero-based owned-record index, original framed
line length/SHA-256 and normalized payload length/SHA-256. No raw serial line,
arbitrary message or private input path is exported.

Read-only no-follow descriptors stay open during inspection. Final rereads
require every source and input path still names the same regular inode, with
unchanged metadata and bytes, before transcript_complete is set. A byte-equal
replacement inode fails. Existing output files are never overwritten. Failure
returns a finite stage/category and, when available, the offending line's
identity; it does not emit a successful child result first.

A successful result grants **owned transcript completion only**. It leaves
guest execution, full XNU runtime, production Sosetta traps, scheduling/context
switches, pthread registration, Apple userspace, macOS boot, physical execution
and the kernel/root/runtime binding explicitly false. CPU feature/trap evidence,
the actual kernel/runtime/root identities, original runtime constraints and
exit status still belong to the existing live-run admission. A text file cannot
supply those facts. No b12 input or old observation is requalified by this tool.

The existing test_route_a_sosetta_userspace.py entry retains its original four
methods and adds twelve ordinary methods. These exercise canonical protocols,
failures, actual temporary-file retention, normal/optimized CLI behavior and,
when the existing compiler setting is present, real builder artifacts paired
with an explicitly authored transcript. The latter still establishes no guest
result. The existing source CI already selects this exact test entry and sets
ROUTE_A_SOSETTA_INIT_CLANG; no workflow change is needed. These new methods are
source-authored here and await their own published-head CI result.


## Retain a finite observation of an owned failure

A failed transcript still returns exit 1 and keeps its original error, physical
line and record identity. The success parser, completion grammar and all ten
runtime/guest qualifications are unchanged.

After the original source/object/program/build checks have passed, a
program_reported_failure may carry a separate failure_observation. This is a
data-only reading of the three records that route_a_init.S writes at
Lprobe_failed: FAILED check, ACTUAL value and EXPECTED value, in that order.
All numbers must use the source's sixteen lowercase hexadecimal digits.
The check must be 0 through 19, its prefix must agree with the source's phase,
and its declared expected value must match that check site's x1 immediate.
Check 0 precedes PID1 startup; checks 1–12 precede SELECT_BEGIN; check 13 is
between SELECT_BEGIN and SELECT_RETURN; checks 14–19 precede COMPLETED.
A single canonical console-open fallback is still permitted at its original
position. Actual and expected must differ. A later owned marker, duplicate,
missing field, unknown record, inconsistent phase, control byte or noncanonical
integer prevents a complete triplet. Unrelated lines remain opaque.

The finite fields contain the program-reported check, canonical hexadecimal
actual/expected values, and three original line/payload identities. The values
are declarations from the supplied text, not authenticated register values or
evidence that an instruction, trap, scheduler, kernel or physical device ran.
A source-shaped failure does not establish its cause. No raw serial line or
private input path is exported.

The same already-open source and input descriptors are rechecked before that
failure observation can be marked triplet_complete. If a path changes inode,
metadata or bytes, the observation remains unavailable and records a separate
finite retention_error. Missing or malformed triplets likewise remain
unavailable. A secondary diagnostic or retention error cannot replace the
original transcript rejection. No observed values are published as a complete
triplet before both parsing and final retention finish.

The nested inputs_retained/sources_retained fields describe only this failed
input inspection. The original top-level transcript_complete, inputs_retained,
sources_retained and static_object_to_program_replayed remain false, and the
CLI still exits 1. The existing 16 MiB/256-record/128 KiB budgets apply.

This continuation keeps the original sixteen test methods and adds seven
ordinary methods. Authored LF/CRLF data cover all twenty numbered failure sites,
fallback and phase boundaries, missing/duplicate/malformed records, original
static binding, real writes/replacements/removal of temporary input paths, real
copied-source changes, and normal/optimized CLI exit 1. Mutation hooks invoke
the real original parser and leave static verification and FD/path rechecks
active. These are source-authored tests awaiting this revision's normal CI;
they do not supply a b12 input or any new runtime observation.
