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
