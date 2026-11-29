# Ordinary ARM64 copyio PAN access windows

This increment compiles the existing XNU `osfmk/arm64/copyio.c` implementation with its checked PAN access windows enabled. It preserves the prepared source, exported headers, original object, ordinary ARM64 ABI, generic CPU selection, address validation, and error propagation.

The linked baseline used `XNU_NATIVE_PAN=0`. On the actual Cortex-A76 fixture, the first user `open` reached `copyinstr` with the hardware PAN bit set; its old object had no privileged user-access window. The fix enables the implementation already present in the source. It does not weaken page permissions or turn PAN off globally.

## Exact change

The candidate command differs from the recorded compile recipe in three ways:

1. The object is written to a fresh, owned output directory.
2. The **one existing separated** `-D XNU_NATIVE_PAN=0` definition becomes `-D XNU_NATIVE_PAN=1`.
3. `-Xclang -target-feature -Xclang +pan` enables only the corresponding LLVM backend feature. `-mcpu=generic` is preserved.

The third change is necessary, not cosmetic. The first actual candidate, with only the preprocessor definition changed, failed with 16 `invalid register "pan" for llvm.read_register` errors. Its failure receipt and full diagnostics remain under `evidence/compile001`. LLVM names this separate feature `pan` in [AArch64Features.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/AArch64Features.td). The actual compiler used here is pinned by SHA-256 in the receipts; the upstream link is an explanation of the feature, not a substitute for that compiler identity.

## Validation performed

| Check | Actual result |
|---|---|
| Recompile the original recipe, changing only the output path | Entire baseline object is byte-identical to the linked object, including its full SHA-256. All non-debug sections, zero-fill sizes, and relocation records also match. |
| Original-source macro-only candidate | Failed as described above; preserved. |
| Original-source PAN macro plus backend feature | Actual target compile passed; no source edits. |
| Protected inputs | All 400 recorded inputs remain unchanged, including source, source/exported BCM2837 headers, compiler, original object, native input and file list. |
| Eight emitted access windows | Actual instruction/relocation checks passed for `copyin`, `copyout`, `copyinstr`, 32/64-bit atomic input/output, and atomic wait. |
| Original entry assertion | Every checked function retains the PAN read, nonzero branch, assertion descriptor, and `BRK #0xbffc` failure. |
| Return path | `MSR PAN,#0` immediately precedes the real low-level copy call and `MSR PAN,#1` immediately follows it, before handling success or errno. |
| Added assertion dependency | The only new undefined import is `_mach_assert_jump_key`, which already has a real definition in the pinned native kernel. No stub was introduced. |
| Public helper | Stage-only baseline and candidate argv each match the actual compile receipt element-for-element except for the owned output path. No additional compilation or guest was run for this check. |

The first object checker required the undefined-import sets to be identical and rejected the genuine assertion jump-key reference. The original checker and rejection are preserved. The corrected checker requires exactly that one additional import, retains all old imports, and verifies its existing native definition. The target object did not change during this checker correction.

## Pins

| Input or output | SHA-256 |
|---|---|
| Prepared `copyio.c` | `3be70427aebd03f130de44ca06db5adcbf16a9576fa43b9ccc47a50f29930456` |
| Recorded `copyio.o.json` | `3fadc7c312a2f5aa6d384484f1673cd2dd9cc06698277eaacfc5da45cc31892d` |
| Source and exported `BCM2837.h` | `72f19d77aeae88bbf67c75091f0041388fc41192ee5181d49d238889929c8d51` |
| Original object / exact baseline | `c8dcc0ecab436cdb322d2d8ee6ac55bbe6692c8d9e8ca65e9214d6c871ff7315` |
| Successful candidate object, 110336 bytes | `1d00d8d20dd406ca4a39d048f09642b502944e03c96a34e9b47d28a0edafb177` |
| Original native kernel | `8f13f53c5840d92bbdca7099a35ee434ccdb15e5694af553649e6c0677f8b81d` |
| Successful target compile receipt | `4d0b7a8e46e8ef60b35ffcf753efdd06073516221ab6345725ff18f0675af79a` |
| Eight-function object gate receipt | `fc2c7347afcbfa7c68363103540203329e9c5edcec6e427236d217a0a5cd989d` |
| Public command-equivalence receipt | `f1cbe8aa1c2db18642fccb8bca9f301781fcb8bc9813e72e732567577a16553c` |

The source package contains scripts and evidence, not the original Apple kernelcache, kernel objects, or disk images.

## Reproduce

The helper takes explicit input paths. Those files must contain the pinned bytes, and the paths embedded in the recorded compiler recipe must be accessible in the build environment. Output must be a **new scratch directory outside the prepared tree, source repository, original object directory and native-input directories**.

```sh
python3 scripts/build_route_a_copyio_pan.py \
  --recipe /absolute/compile-root/osfmk/DEVELOPMENT/copyio.o.json \
  --baseline-native /absolute/native-platform001/kernel.fileset-input.macho \
  --filelist /absolute/native-platform001/native.filelist \
  --input-manifest /absolute/native-platform001/link-inputs-before.json \
  --output /absolute/fresh-scratch/copyio-pan-stage \
  --stage-only
```

Stage mode writes the planned commands and input identities without invoking the compiler. To compile, use the same arguments with another fresh output directory and omit `--stage-only`. Run that actual compile through the environment's normal heavy-work scheduler. The helper first requires an identical baseline, then compiles the candidate and checks its real Mach-O windows and existing assertion-key definition. It never links a kernel or runs a guest.

The object gate can also be run independently:

```sh
python3 scripts/route_a_copyio_pan/verify_copyio_pan.py \
  --baseline /absolute/qualified-output/baseline.o \
  --candidate /absolute/qualified-output/copyio-pan.o \
  --native /absolute/native-platform001/kernel.fileset-input.macho \
  --output /absolute/fresh-scratch/copyio-pan-object-gates.json
```

## Integration boundary

Replace only the uniquely identified original `copyio.o` entry in the next full native link. The complete link and fresh collection mapping remain a separate step. The retained entry assertion requires PAN to have been initialized before user-memory accesses, including pre-EL0 setup; enabling these windows alone does not establish that CPU initialization contract. Preserve that assertion and observe any real failure. Kernel linking, successful exec, and successful PID1 console I/O are separate runtime claims.
