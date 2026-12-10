# Isolated arm64e RELEASE comparison build

This recipe builds a symbol-bearing XNU RELEASE LTO image for layout and symbol
comparison. It has no kernel execution step. The source remains XNU
12377.121.6 (`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`) with the retained
ordinary-arm64 preparation; the Darwin 27.0.0 build label does not identify a new
upstream source release.

The native ordinary-arm64 kernel, installed toolchain, prepared source, SDK, and
verified CoreCrypto archive remain inputs. Each attempt uses a new output tree.
This work does not continue the separate Image4/AMFI provider-conversion path.

## Why the comparison profile is explicit

The existing arm64e RELEASE attempt first stopped in `mac_audit.c` because the
compiler did not implement the fourth `__ptrauth` argument. The authenticated-null
compiler patch and its qualification are documented in
[ROUTE_A_CLANG_AUTHENTICATED_NULL.md](ROUTE_A_CLANG_AUTHENTICATED_NULL.md).

After that correction, `bsd/dev/arm64/sysctl.c` exposed a profile inconsistency:
the arm64e target enabled `ptrauth_calls`, while the BCM2837 header omitted the
`HAS_APPLE_PAC` branch that declares and implements
`ml_task_get_disable_user_jop`. The comparison applies the complete fixed upstream
native-PAC key and EL0-transition patches to its private source copy. The BCM2837
header patch changes only its context to preserve the retained PAN and CPMU
definitions. It does not introduce a dummy getter or remove pointer
authentication.

The next attempt reached `osfmk/arm64/cswitch.s` and rejected DIT system-register
instructions. Defining XNU's `__ARM_ARCH_8_5__` macro does not select that ISA in
the compiler backend. The final recipe uses `-march=armv8.5-a` as well as the
matching XNU architecture macros. Clang does not automatically define those
Apple-style macros. A direct DIT assembly probe failed with the default target
and passed with the explicit backend ISA; the real `cswitch.o` subsequently
compiled.

The BCM2837 configuration name describes the retained build configuration. This
arm64e ARMv8.5 comparison is not an execution profile for a BCM2837 CPU.

The next full compilation reached the LTO link and exposed two host-tool gaps:
`libLTO.so` had not been built, and the installed ld64 956.6 had been configured
with `--disable-lto-support`. That linker can return success while warning that
it ignored the bitcode input. The recipe therefore requires an isolated ld64
with LTO support and a matching LLVM 24 library. Its small authenticated-null
bitcode probe must produce a real Mach-O code-generation object before the XNU
build starts; exit status alone does not pass the check.
The probe includes a small native object, as XNU's intermediate link does:
`ld -r` with only bitcode intentionally produces merged bitcode instead.

Actual kernel LTO then exposed a separate ABI mismatch: the retained CoreCrypto,
profiling, firehose, ArmCpu, and ArmDTPlatform archives were ordinary arm64, while
the comparison is arm64e. The recipe compiles all five from their real sources.
It validates every native object's Mach-O CPU subtype against the kernel's LTO
object. It preserves the original archives and does not change an object header
to claim a different ABI.

Once those archive dependencies resolved, the real ArmCpu implementation exposed
its remaining weak-import reference to `arm64_platform_sleep_hook`. The prepared
XNU source lacked the callback. The comparison now applies the repository's
existing `route-a-kernel-sleep-callback-12377.patch`: the typed definition and both
`ml_arm_sleep` call sites from the fixed public source. This is actual callback
wiring; complete board sleep policy and recovery have not been qualified here.

## Compiler qualification and inputs

`scripts/run_route_a_arm64e_reference.py` requires the IR and runtime reports
produced by the two authenticated-null qualification scripts. The same compiler
SHA-256 must appear in both reports and match the executable. Every IR check must
pass, including at least the 38 checks added with the static-storage and atomic
wrapper corrections. The runtime report must contain positive exit 0 and
forged-zero exit 42 with ESR `0x72000002`.

The wrapper then reads the environment from the one successful link command in a
verified `route-a-corecrypto-build-v1` report. The builder rechecks the sizes and
SHA-256 values of the retained platform/CoreCrypto archives. These ordinary-arm64
inputs establish provenance; the final link uses newly compiled arm64e archives.
Source and SDK
content, patch digests, compiler identity/environment, build versions, host
tools, and scheduling options enter the comparison cache identity. Hashes are
recorded in the attempt; the original 236-file repository source manifest is not
rewritten.

The wrapper fixes the comparison target to `arm64e-apple-ios27.0`, the backend to
ARMv8.5-A, and the four XNU architecture macros to the same profile. It preserves
function-pointer type discrimination and the real authenticated-null code paths.
The `LIBLTO` environment variable binds ld64 to the exact private library. A
link-only make override selects the private ld64 through the existing Clang
driver; it does not alter the kernel compilation flags.

## Build the missing LTO host tools

Use the same fixed LLVM source/build tree as the qualified compiler. The first
command compiles exactly the two libLTO C API translation units and links the
existing LLVM archives; it refuses to start a full LLVM rebuild when those
archives are absent. The second command copies the retained cctools source,
configures LTO support against the real library and LLVM headers, and builds
ld64 with one job. Neither command installs over the original toolchain.

```sh
python3 scripts/build_route_a_liblto.py \
  --llvm-source /work/route-a-continue-20261123/toolchain-work/llvm-project \
  --llvm-build /work/route-a-continue-20261123/toolchain-work/llvm-build \
  --output /work/my-liblto

python3 scripts/build_route_a_ld64_lto.py \
  --source /work/route-a-continue-20261123/toolchain-work/host-attempts/run-001/cctools-port/cctools \
  --llvm-source /work/route-a-continue-20261123/toolchain-work/llvm-project \
  --llvm-build /work/route-a-continue-20261123/toolchain-work/llvm-build \
  --liblto /work/my-liblto/libLTO.so \
  --libdispatch /work/route-a-continue-20261123/toolchain/CommandLineTools/usr/libdispatch \
  --output /work/my-ld64-lto
```

The scoped `llvm-config-lto-view` generated for cctools exposes only the real
header and library directories and rejects every other query. Configure still
links its `lto_get_version` check against the actual library. The build records
source/header/archive digests, commands, library API version, linker identity,
and whether retained inputs changed.

## Run in an approved Crater/cloud CI build lane

Use an approved Crater/cloud CI build lane for this complete reference build,
with a human-readable task log. CT102 is not a build, relink, or conversion
environment; it may only serve as a historical artifact index or run
already-built binaries. The recipe defaults to one build job and passes a
6144 MiB scheduling budget. It does not change the build lane's memory, swap,
or CPU limits. An existing output directory is rejected so failed attempts
remain available.

```sh
python3 scripts/run_route_a_arm64e_reference.py \
  --output /work/my-reference-attempt \
  --source /work/route-a-continue-20261123/kernel-build/.cache/xnu-work \
  --sdk /work/route-a-continue-20261123/kernel-build/.cache/fakeroot \
  --prepared-build /work/route-a-continue-20261123/kernel-build \
  --platform-root /work/route-a-platform-20261124/attempt-002 \
  --build-report /work/continuation-20261127-triline-unixnu/a02-corecrypto-ab-v2-ssd005/build-a/report.json \
  --clang /work/continuation-20261127-triline-unixnu/xnu-chain-20261129/bin/clang-24-atomic005 \
  --liblto /work/my-liblto/libLTO.so \
  --linker /work/my-ld64-lto/bin/ld \
  --resource-dir /work/route-a-continue-20261123/toolchain/llvm/lib/clang/24 \
  --compiler-ir-report /work/continuation-20261127-triline-unixnu/xnu-chain-20261129/published-ir-003/report.json \
  --compiler-runtime-report /work/continuation-20261127-triline-unixnu/xnu-chain-20261129/published-runtime-004/result.json
```

The wrapper runs three explicit stages. First it compiles the complete RELEASE
kernel and requires real LTO machine code. The initial link retains its expected
ordinary-arm64 archive mismatch diagnostics. It records the exact object hashes
and the real RELEASE C++ compile recipe before stopping this stage.

Second, `build_route_a_arm64e_archives.py` recompiles 538 translation units:
529 CoreCrypto, six LLVM profiling, one firehose, and one each for ArmCpu and
ArmDTPlatform. CoreCrypto replays the verified source/dependency closure and
archive order. Profiling and firehose use their prepared source recipes. The two
platform drivers inherit the current RELEASE kernel's actual C++ options and
header set, with native objects for the archive. Pointer authentication remains
enabled. Before every compilation, the same command's preprocessing options run
an actual `-M` dependency scan. The builder hashes that input closure before
compilation, requires the actual `-MD` closure to match, and rechecks those hashes
after the object and at the end of the archive stage. This also covers new
arm64e conditional headers and the profiling, firehose, and platform headers;
a dependency inventory first collected after compilation is not called an
unchanged-input proof. The final-link gate checks both bound dependency manifests.
The original source, SDK, and ordinary archives are retained; all new
objects, dependencies, logs, and archives are under the comparison attempt.

Third, the builder resumes only if the compilation inputs and object hashes
still match. It selects all five matching archives explicitly, including the
profiling library and firehose path, so the SDK cannot silently supply the old
ABI. It records the final link command and the audited export omissions, then
requires the normal strict link to succeed. Real undefined references remain
errors. Failed stages stop the wrapper and retain their evidence.

The output records the exact commands, profile patches, reports, compiler digest,
source manifest, object identities, build logs, and final result. The symbol-bearing
image, if linking succeeds, is
`build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf` beneath that
output directory.

## Meaning of a successful link

This recipe does not create observation-hook or provider symbol stubs. It only
omits the 67 specifically audited export-list requests recorded in
[`route-a-arm64e-reference-exports.json`](../upstream/route-a-arm64e-reference-exports.json).
Each omission requires an export-only diagnostic from the actual initial link,
absence from the actual linked symbol definitions, and the original export-list
hash. The audit retains each symbol's list and line, source search evidence, and
the configuration reason: 65 have no implementation candidate in the retained
public source; two pmap interfaces exist only in the excluded x86_64/SPTM sources.
The file-selection record shows that this kernel compiles the non-SPTM ARM pmap.
No other undefined name is automatically omitted, and an actual object reference
still fails the final link. These operations apply only to the symbol/layout
reference. The resulting image is not a runtime kernel.

The native-PAC profile also shares one architectural key set across its modeled
contexts; this recipe has not validated a production key-isolation design.
Passing the small compiler runtime probe establishes its pointer-authentication
semantics, not XNU boot or Darwin userspace. The newly compiled arm64e libraries
do not inherit the retained ordinary-arm64 CoreCrypto runtime proof. Final
comparison result records carry `non_executable: true`,
`runtime_kernel_executed: false`, and `runtime_validation_inherited: false`.

## Validation evidence

The real comparison link succeeded with a 16,254,816-byte Mach-O arm64e image.
Independent load-command and symbol-table inspection found no undefined symbols;
CoreCrypto, firehose, profiling, ArmCpu, and the typed sleep callback all have
actual section-backed definitions.

The three-stage wrapper also ran from a new output directory in reference012:
source/LTO, all 538 archive translation units, and final link each exited zero.
Review then identified that newly discovered support dependencies had first been
inventoried after compilation. Reference013 replayed the corrected archive
helper, the current dependency/export gates, and the strict final link against
the unchanged kernel object set. It rejected the older post-only report and bound
every actual compile's dependency closure before that compile. The evidence
records both versions and does not extend the old proof's scope.

The corrected result has 1502 distinct precompile-bound dependencies,
538 actual archive translation units, 67 audited export-only omissions, and zero
undefined kernel symbols. Its image SHA-256 is
`2b9b522fbf47b7921096f93369036c8f6b468a16ff4b5918be99891412d00035`.
The source manifest still contains the same 236 verified source/license files.
Exact inputs, commands, artifact identities, negative checks, and runtime limits
are in
[route-a-arm64e-reference-20261129.json](evidence/route-a-arm64e-reference-20261129.json).

## Provenance

The comparison builder is adapted from the fixed upstream
[`build-fileset-release-reference.py`](https://github.com/UniXNU/UniXNU/blob/fdf81eaa832ce5c850d3c53c698407aa722a4653/scripts/build-fileset-release-reference.py).
The native-PAC profile patches come from
[`8542980d02b4d2cc5c32ee3542de1760b2562aac`](https://github.com/UniXNU/UniXNU/tree/8542980d02b4d2cc5c32ee3542de1760b2562aac/patches/xnu-12377).
Git blob identities, original and adapted SHA-256 values, the exact context
adaptation, and the BSD-2-Clause-Patent license are recorded in
[`upstream/route-a-arm64e-reference.json`](../upstream/route-a-arm64e-reference.json).
