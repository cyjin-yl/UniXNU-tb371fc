# Owned syscall-38 input and ordinary error-return checks

This package prepares a separately signed owned PID 1 input for one
namespace-zero syscall-38 observation on the Route A TB371FC QEMU machine.
The new input and the host state checker are qualified for their recorded
static checks. Actual dispatch, the error-return machine path, AMFI acceptance,
a new root generation and guest execution remain unqualified.

The [preparation receipt](evidence/route-a-owned-syscall38-preparation-20261201.json)
binds the exact source, input and report hashes. It keeps the earlier
[synthesized syscall model](ROUTE_A_NONTPRO_STARTUP.md) separate from the
future real XNU observation.

## A distinct ordinary error-return contract

The prepared systemcalls.c has SHA-256
7eb44232e6da37c8e6f5d2317ed5cf1d55d02032410b0ddf7007e4ca7b495df4.
Its 64-bit ordinary error path writes x0=error, writes x1=0 and sets CF.
The ERESTART and EJUSTRETURN cases take separate paths. The syscall entry
first clears CF; the final positive-error transformation is consequently
the entry CPSR with CF set.

[route_a_ordinary_error.py](../scripts/route_a_ordinary_error.py) requires
an explicit positive signed-int errno and an explicit Boolean x18 policy.
It compares every saved register, including FAR, from syscall entry to the
completed return helper. Only x0, x1 and CF may change at that stage. It then
compares all 33 restored registers and every CPSR bit with the actual EL0
snapshot after applying the independently observed final x18 policy.
It does not modify either input frame.

The existing
[successful-return checker](../scripts/route_a_ordinary_return.py)
is byte-identical to main 10c244fa. Its CF=0 requirement is retained. The new
module also rejects successful, restart and special-return inputs.

Raw debugger reply hashes, frame/thread identity, the actual handler return,
invocation ordering and the final x18 gate observations remain obligations of
the execution sealer. Passing a state-mapping unit test cannot establish
those facts. The new helper returns actual_xnu_dispatch_verified=false.

Fifteen new unittest methods and the fifteen existing success/raw-chain
methods pass. The new cases include paired tampering of both prepared and
actual state, corruption of each register and CPSR bit, nonzero x1 remaining
after an error, unknown x18 policies, invalid inventories and types, and a
rewound restart PC.

## New signed owned init

The [owned assembly](../scripts/route_a_syscall38/entry.S) retains the
console, getpid, write and heartbeat behavior of the earlier ordinary init.
It inserts one direct positive-x16 syscall after the initial identity output.

| Input | Frozen value |
| --- | --- |
| Syscall instruction | svc #0x80 |
| x16 | 38 |
| x0 namespace | 0 |
| x1 sentinel | 0x5151 |
| x2 | 0 |
| x3 | SP + 0x88 |
| x18 sentinel | 0x1818 |
| Input NZCV | 0x90000000 |
| Protected stack region | SP + 0x80, 48 bytes |
| Pointer slot | SP + 0x88, pointing to SP + 0xa0 |
| Target word | Zero |
| Separate result storage | SP + 0x40, 32 bytes |

The protected region contains four nonzero canaries, the owned pointer slot,
and the zero target word. Its future runtime claim is exactly that the
observed bytes before and after the call are unchanged. The handler's complete
static no-store body is a separate fact.

The SVC is at code offset 200. The post-SVC symbol is at offset 204, before
its MRS NZCV instruction executes. An execution observer must stop there
before local processing clobbers any register. The program subsequently
records its actual x0/x1/NZCV/x3 result, checks the expected errno/carry and
owned bytes, prints the actual errno, and resumes ordinary PID 1 heartbeats.
A local mismatch prints a distinct marker and parks PID 1.

[The input builder](../scripts/build_route_a_syscall38.py) requires the
exact independently encoded 16-word setup, SVC, and three-word post prefix.
It checks all 700 code bytes as 175 ordinary A64 instructions and exactly
seven Darwin SVC sites. String literals lie beyond the explicit code bound.
It uses the existing relocation-free Mach-O builder and independent page-seal
verifier, with their original fixed owner identifier. The new bytes produce a
new file hash and cdhash.

| Artifact | Identity |
| --- | --- |
| Signed owned executable | 33,161 bytes |
| File SHA-256 | b960ceca64c7d988b2b19728c51f7e5693868a258cdbec76eecf70fb1c506100 |
| Code SHA-256 | d81687c3dc1129e8b37daf1c29720f29994531ec0eadf508f9c431b901d6d635 |
| 20-byte cdhash | 4dbc30a16ab20fc12393a3db248d11790f9e50b1 |
| CodeDirectory SHA-256 | 4dbc30a16ab20fc12393a3db248d11790f9e50b1b4cdf9e0d9a1cc133cabdc10 |

All eight sealed 4 KiB pages pass verification. The input has no CMS identity,
platform claim, entitlement, dynamic loader or dependency. Ten mutations of
the signed image or fixed syscall setup are rejected. The compiler, source
files and object are rechecked; the assembly process group is reaped.

A new output directory is required:

~~~sh
python3 -B scripts/build_route_a_syscall38.py \
  --clang /absolute/path/to/qualified/clang \
  --output /absolute/path/to/new-build
~~~

This command creates the signed executable and build receipt. A later root
generation requires its own root image, Engineering TrustCache entry for the
new cdhash, signed owner manifest, UUID/generation record and complete input
freeze. Those artifacts have not been created in this preparation.

## Current native and collection binding

The earlier raw-pointer binder correctly rejects native-owner003's
sysent[38], because this native input contains format-6 rebase chains.
That failure is preserved as native-binding001.json. Its strict contract
has not been changed.

A separate read-only diagnostic rehashes the current native, collection,
loaded image and prior loader report. It checks the actual link filelist,
compiled object relocations, source/recipe pins, 558-entry table and
24-byte stride. It then uses the existing strict format-6 and format-8
readers to verify these selected targets:

| Location | Current address |
| --- | --- |
| Native sysent[38] | 0xfffffff0071df568 |
| Native handler | 0xfffffff00781736c |
| Collection sysent[38] | 0xfffffff007e23568 |
| Collection handler | 0xfffffff00b1df36c |
| Collection munger | 0xfffffff00af27ad8 |
| Collection unix_syscall | 0xfffffff00b390a68 |
| Collection return helper | 0xfffffff00b390ec8 |

Both handler function-start extents are exactly 24 bytes, equal to the
complete compiled object function. Its SHA-256 is
91e655e45640718bb0c93580c552954fae543808d9820903b5288da9c0adcc0e.
Namespace zero returns errno 45; the function contains no memory store.
The ABI tail remains return_type=1, argument_count=1, argument_bytes32=4.

The ordinary loader preserves the collection's encoded chain words.
The selected encoded sysent bytes and complete handler bytes match the
loaded RAM image. The loader report explicitly assigns chain expansion to
real XNU arm_init. Expected expanded pointers are recorded as expectations,
with observed=false. This preparation has not read a live expanded table.

## Required real execution chain

The eventual observer and independent sealer must establish all of these
facts for the same invocation:

1. The actual owned code, SVC PC, complete input registers and 48 protected
   bytes match this newly signed input at EL0.
2. The real unix_syscall entry supplies the matching 296-byte saved state,
   x16=38 and ESR=0x56000080. Live sysent[38] contains the expected expanded
   handler/munger pointers and unchanged ABI fields.
3. At handler entry, x0 is the process pointer and x1 points to uu_arg.
   Namespace zero must be read from that argument memory. The actual LR-4
   BLR callsite and target must belong to the matched dispatcher.
4. The handler returns errno 45 at its observed LR with matching kernel
   SP, thread and callee-saved context. This distinguishes a handler call
   from an earlier filter returning the same errno.
5. The return helper receives the same saved-state pointer, matching
   callp and errno, and completes the checked error transformation.
6. The existing byte-bound ordinary x18 gate records its actual policy,
   frame/thread identity and zero PACGA marker. Its receipt can be checked
   independently of the new positive-error state predicate.
7. The first post-SVC EL0 snapshot matches every restored register and
   CPSR bit. The protected region's before/after bytes are equal.
8. The owned PID 1 subsequently continues with real ordinary syscalls.

No guest was started for this preparation. A future isolated run may reuse
the unchanged native/collection/QEMU bytes after revalidation, using a fresh
owned root generation. The resource plan remains one 896 MiB TB371FC guest,
instruction-4ns clock and a 300-second observation budget under the existing
admission and cleanup driver. Actual syscall-38 dispatch, full A01, original
Apple userspace and physical XNU boot remain false until their respective
evidence exists.
