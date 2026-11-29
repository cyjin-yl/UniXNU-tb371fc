# Route A: ordinary ARM64 kernel to owned userspace

Boot 040 reached and executed the project's own static ARM64 init as PID 1.
It opened `/dev/console`, printed its initial message, completed a timed
`select`, obtained PID 1 again and printed a heartbeat. Eight actual returns
to AArch64 EL0 were checked against the complete 472-byte program, the stopped
instruction, its preceding SVC, the saved syscall state and the live registers.

This qualifies the owned userspace boot milestone in the QEMU fixture. The
program installed at `/sbin/launchd` is the project's test init; it is not
Apple launchd. The original Apple userspace/cache conversion and a physical
TB371FC boot remain separate qualifications.

The machine-readable record is
[route-a-qemu-userspace-20261129.json](evidence/route-a-qemu-userspace-20261129.json).
The independent raw-register and UART review is
[boot040-owned-userspace-review.json](evidence/route-a-qemu-userspace/boot040-owned-userspace-review.json).
The earlier platform, provider and root-device work is documented in
[ROUTE_A_QEMU_PLATFORM.md](ROUTE_A_QEMU_PLATFORM.md).

## What the guest actually did

The collection completed native VM finalization, retained-provider startup,
RTC/calendar initialization and the real ArmCpu/GIC timer path. The original
APFS provider registered its filesystem. The native memory-disk path selected
`md0` from the explicit RAMDisk reservation and mounted the unsealed
`RouteATestRoot` volume. Native exec loaded the signed owned init, with the
existing AMFI and trust-cache paths retained.

The observed code base was `0x100e78000`; this was derived from the actual
saved user PC, not imposed as a fixed PIE address. All eight EL0 snapshots
matched the same complete program bytes, SHA-256
`5c2d89343cecef38984aa5edcb7c0451e9fd3408e46069fb2a1a423c7cf5ec62`.

| Return | Actual syscall | Actual result | Checked behavior |
| --- | --- | --- | --- |
| 1 | `open(5)` | fd `0` | Same pathname pointer reads `/dev/console\0`; flags `2`, mode `0`, error `0`, carry clear |
| 2 | `getpid(20)` | `1` | Real PID 1 in the EL0 return register |
| 3 | `write(4)` | `30` bytes | Initial-message prefix completed |
| 4 | `write(4)` | `17` bytes | Initial PID text completed |
| 5 | `select(93)` | `0` | The first timed wait completed through the real syscall return path |
| 6 | `getpid(20)` | `1` | PID 1 observed again after the wait |
| 7 | `write(4)` | `36` bytes | Heartbeat prefix completed |
| 8 | `write(4)` | `17` bytes | Heartbeat PID text completed |

The UART contained these two message bodies:

```text
ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001
ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001
```

The actual UART terminators are CR CR LF. The raw-byte review checks that exact
sequence; it does not silently normalize away a failed comparison. Its first
review attempt expected only CR LF and was retained as an observer-format
failure before the exact-byte correction.

At the bounded observation stop, the second `select` was pending, the real
timer interrupt count was 378 and the guest was not in a panic. One complete
heartbeat interval was observed. This is not a long-duration stability test.
QEMU was stopped by SIGTERM, exited with code 0 and was reaped.

The original generic entry report still says `failed` with
`debugger-snapshot-incomplete`: that adapter's success condition expects its
debugger-trap snapshot. Its generic `userland_execution_observed=false` field
was not rewritten. The separately checked owned-userspace milestone is bound
to the complete progress receipt, actual EL0 replies and UART bytes.

## The two PAN fixes

Both changes compile existing source paths. Neither `copyio.c` nor
`arm_init.c` was edited. The exact existing `XNU_NATIVE_PAN=0` token is replaced
with `XNU_NATIVE_PAN=1`, and LLVM receives only the required backend feature:

```text
-Xclang -target-feature -Xclang +pan
```

The compiler CPU remains `-mcpu=generic`; the guest CPU remains Cortex-A76.
The rest of the kernel was not rebuilt with a different global PAN setting.

### User-copy windows

Boot 038 reached the first EL0 `open`, but its kernel `copyinstr` repeatedly
faulted on the user pathname with PSTATE.PAN set. The linked copyio object had
been built with the PAN path disabled. The retained exception tail showed
the same EL1 read, L3 permission fault and return to the same load instruction.

The initial macro-only candidate failed to compile because the generic LLVM
backend did not recognize the PAN register. That failed compile is preserved.
Adding the single `+pan` backend feature produced the qualified object.

The real object gate checks all eight copyin/copyout/copyinstr and atomic
wrappers. Each keeps its original entry check and `BRK #0xbffc` assertion,
opens the temporary PAN=0 window immediately around the original copy
operation, and restores PAN=1 before handling its result. The normal assertion
jump-key import resolves to the existing native definition. No new successful
stub is introduced.

### Boot, CPU and idle initialization

Boot 039 then exposed the missing initial condition: `load_init_program`
called `copyout` before the first user exec, with saved CPSR `0x60000204`
and PAN clear. The new wrapper correctly stopped at its original assertion.
Its trap-time x8 contained the assertion descriptor, not the earlier MRS
result; the saved PSTATE and actual branch path establish PAN=0.

The second object enables the three existing PAN=1 writes in `arm_init`,
`arm_init_cpu` and `arm_init_idle_cpu`, before ordinary startup, secondary CPU
entry or thread restoration. The actual baseline object was byte-identical
to the linked original. The candidate adds exactly those three PAN=1 writes
and no PAN=0 initialization. The real user-copy windows remain responsible
for temporary access.

The [initialization contract](evidence/route-a-qemu-userspace/boot039-pan-initialization-contract01.json)
and [final native function review](evidence/route-a-qemu-userspace/native-pan001-functions.json)
bind these statements to the actual source, objects and linked code.

## Reproducing the exact build sequence

The public compile helpers are:

- [build_route_a_copyio_pan.py](../scripts/build_route_a_copyio_pan.py), with
  [copyio inputs and object gates](../scripts/route_a_copyio_pan/README.md).
- [build_route_a_arm_init_pan.py](../scripts/build_route_a_arm_init_pan.py), with
  [initialization inputs and object gates](../scripts/route_a_arm_init_pan/README.md).
- [build_route_a_uaccess.py](../scripts/build_route_a_uaccess.py), which stages
  or executes the exact native link replacements.

Supply the pinned prepared source, recorded compile recipes, preceding native
filelist and link-input manifest. All output directories must be fresh siblings
outside the prepared tree, source repository and protected input directories.
Each compile helper reproduces its baseline and checks the actual object
instructions; `--stage-only` never counts as a successful compile receipt.

The sequence deliberately preserves the two actual native increments:

1. Start with the qualified platform native `8f13f53c…`. Build the checked
   copyio object using its public compile helper.
2. Link it with `build_route_a_uaccess.py --copyio-only`. This produces the
   intermediate `229d645c…` native required by the initialization gate. This
   phase has no PAN bootstrap initialization and is not a complete userspace
   candidate.
3. Build the initialization object using that intermediate native and its
   actual filelist/input manifest. The original `arm_init.o` remains the same
   byte-for-byte baseline.
4. Run the default link phase against the original platform `8f13f53c…`
   filelist, supplying both successful receipts. It replaces exactly two
   distinct objects and produces the complete `36f715e0…` native.
5. Recompute the retained-provider map for that new native. The successful
   actual map/emission invocation is preserved as
   [run028.py](evidence/route-a-qemu-userspace/run028.py). It selects the
   original pthread KEC along with AppleImage4, AMFI, Image4 and APFS, preserves
   the reviewed early-security registration and runs the production C loader.

The link command shape for the complete phase is:

```sh
python3 scripts/build_route_a_uaccess.py \
  --copyio-report "$ROUTE_A_COPYIO_REPORT" \
  --copyio-report-sha256 "$ROUTE_A_COPYIO_REPORT_SHA" \
  --arm-init-report "$ROUTE_A_ARM_INIT_REPORT" \
  --arm-init-report-sha256 "$ROUTE_A_ARM_INIT_REPORT_SHA" \
  --baseline-native "$ROUTE_A_PLATFORM_NATIVE" \
  --filelist "$ROUTE_A_PLATFORM_FILELIST" \
  --link-recipe "$ROUTE_A_PLATFORM_LINK_RECIPE" \
  --link-environment "$ROUTE_A_LINK_ENVIRONMENT" \
  --output "$ROUTE_A_NEW_NATIVE_DIRECTORY"
```

For the prerequisite phase, omit both arm-init arguments and add
`--copyio-only`. Supplying arm-init inputs with that flag is rejected, as is
omitting them in the default phase. Both the original actual compile receipts
and the explicit portable helper schemas are supported. Portable receipts
must have two real compiler successes and a pinned, passing machine-code gate
bound to the exact baseline and replacement objects.

Both final public phases were staged against the completed real links. Their
filelists were identical and their complete argv, working directories and
environments were equal after substituting owned output paths. This check did
not repeat a compiler, linker or guest. Three narrow rejection tests cover the
phase boundary and rejection of portable stage receipts.

The full links kept every external and named code definition, changed no
prior compiler-local diagnostic labels and preserved all 1,081 link inputs.
The fresh collection had no missing bindings and passed the actual C loader.
The existing mapping still includes recorded reference-order and data
heuristics; a successful exercised path is not a proof of every provider ABI
or every instruction in the collection.

## Runtime input identities

| Input | SHA-256 |
| --- | --- |
| Complete native | `36f715e0a3984bf4bea547787208adcafedbf3c7d12435bd3925490714759a77` |
| Collection | `901a438b5fa781a3ceb47d4532592a672f95816a15d00a0d4b072a6b9a695235` |
| C-loader RAM image | `bd16c7740de0fc6a6836ef307b214a278d902e8970b3a31cf9e70a2880f3b2ba` |
| Owned static init | `766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b` |
| 64 MiB APFS test root | `9c4dba817eacf17e088ffe2c574f955517f4294b68f093200d8d359ab1a25388` |
| Original Static + owner Engineering cache | `3e251e301a4ce36899572bd5f13de0c37eb239b2a8f57d9d2dd6594f51305606` |

The pinned observer and exact boot invocation are
[progress-probe008.py](evidence/route-a-qemu-userspace/progress-probe008.py) and
[run-boot040.py](evidence/route-a-qemu-userspace/run-boot040.py). The observer
requires fresh collection/native/init pins. At EL1 it only records an
unverified candidate user PC. After the real syscall-return helper completes,
it waits for a matching AArch64 EL0 stop before reading user text or the
pathname. Return ownership includes SP and all x19–x29 values, so a different
thread at a shared IOKit return address cannot consume the pending call.

## Preserved boundaries

The VM finalization assertions, RNX mappings and native text hint contract
remain enabled. PAN stays enabled outside the existing checked user-copy
windows. The original PRNG/provider once semantics, pthread early KEC
registration, AMFI checks, truthful CTRR=0 firmware declaration and the
original DTrace initialization assertion remain in place.

The init has a real ad-hoc CodeDirectory and platform flag 0. Its hash is in
an explicit owner Engineering cache after the unchanged original Static
module, under the existing DEVELOPMENT trust-cache capability. It is not
presented as an Apple platform executable. The root volume is an unsealed
test image; the recorded APFS allocation-count and root-snapshot warnings are
preserved, not treated as authenticated-root success.

Image4 nonce synchronization remains unsupported with status 8 on the ordinary
non-PPL backend. No SEP placeholder or PPL/TXM backend was introduced. This
result establishes the bounded owned-init boot chain with real syscalls and
one completed heartbeat interval; it does not establish full Apple userspace,
production security configuration or physical-device readiness.

## Public fileset entry on TB371FC

The fileset adapter now accepts the same platform selection as the ordinary
entry probe. Its default remains `virt`, Cortex-A76 and `instruction-1ns`,
with the original size-derived kernel/boot-args layout. Explicit TB371FC
selection uses the fixed board kernel placement and computes boot_args after
the complete collection. The board keeps eight modeled CPUs and one boot CPU;
an explicit `--cpu` is rejected.

```sh
python3 scripts/probe_route_a_fileset_entry.py \
  --machine tb371fc --native-gicv3 \
  --kernel /absolute/path/to/kernelcache.plain.macho \
  --loaded-image /absolute/path/to/kernel.load.bin \
  --loader-report /absolute/path/to/loader-report.json \
  --seed-file /absolute/path/to/random-seed.bin \
  --ramdisk /absolute/path/to/owned-apfs-root.raw \
  --trust-cache /absolute/path/to/owner-engineering-cache.bin \
  --command-line '-v serial=3 debug=0x14e rd=md0' \
  --clock-mode instruction-1ns \
  --qemu /absolute/path/to/tb371fc-qemu-system-aarch64 \
  --output /absolute/path/to/new-board-fileset-probe --timeout 55
```

The selected collection must already contain its native GIC and checked PAN
build choices and pass the production C loader. Runtime selection does not
recompile the kernel or replace PAN, provider, trust-cache or AMFI behavior.
The shared helper supplies exactly one `armcpu-skip-gic=1`; a conflicting
setting is rejected before execution.

Both explicit firmware files are pinned as inputs. Their ordered, 16 KiB
aligned reservations are encoded in the selected ADT memory-map and passed to
QEMU's loader devices. The existing checks still reject payloads without a
matching synthetic ADT, overlapping/out-of-range reservations, incomplete
RAMDisk pages, and inputs changed during observation. With neither payload
supplied, the legacy and native board ADTs retain their exact previous bytes.

Focused host tests compare the default virt ADT and boot-args bytes with the
pre-integration baseline, decode the board descriptors independently, exercise
the real command-construction path with fake process/GDB peers, and confirm
that changed payload bytes invalidate the report. These tests execute no
native guest. The earlier boot040 userspace result above remains bound to its
own virt input and observer; this public adapter change makes no additional
runtime or userspace qualification.

This integration combines the published fileset/PAN work at
`6c10a26ebf09581c0da2bd37b5807ed7266f0b90` with native GIC support at
`83f0e7ec408fc8f7889bbfd637805ded9460c9b0`. The source manifest updates only
the three changed local-derived entries and retains their previous PR39
identities. The original upstream source and license records are unchanged.
The focused four-module host suite passes 111 tests with no skips.
