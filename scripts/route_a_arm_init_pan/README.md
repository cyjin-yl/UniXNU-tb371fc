# PAN initialization for the existing ordinary ARM64 boot paths

This is the initialization companion to the [checked copyio windows](../route_a_copyio_pan/README.md). The prepared `osfmk/arm/arm_init.c` already initializes PAN in the boot CPU, secondary/resume CPU, and non-retention idle-reset paths. The original object's `XNU_NATIVE_PAN=0` recipe omitted those three writes.

Enabling checked user-memory access exposed that omission before EL0: the retained `copyout` entry assertion observed PAN=0 during initial process setup. The correction enables the existing initialization statements. It does not remove the assertion, change page permissions, rewrite the source, or turn PAN off globally.

## Qualified change

The recorded compile recipe is reproduced exactly for the baseline, with only its output path redirected. The candidate replaces the sole separated `XNU_NATIVE_PAN=0` definition with `XNU_NATIVE_PAN=1` and adds only LLVM's `+pan` target feature. The ordinary ARM64 ABI and `-mcpu=generic` selection remain unchanged. The backend feature is the same narrow requirement established by the preceding copyio compilation.

The actual baseline object is byte-identical to the linked original, including its complete SHA-256. All allocated sections and relocations match. The candidate compiled successfully, and all 411 recorded inputs remained unchanged. Both compile invocations emitted the same 304 existing warnings; their complete logs are retained.

The object checker verifies one real `MSR PAN,#1` in each of `_arm_init`, `_arm_init_cpu`, and `_arm_init_idle_cpu`, with no `PAN=0` write. The boot write precedes the real `machine_startup` call. Undefined imports remain identical. The unchanged pinned source places the secondary/resume and idle writes before restoring the current thread. This is source and object evidence, not a claim that multiple CPUs or sleep/resume have been exercised in a guest.

## Pins and receipts

| Artifact | SHA-256 |
|---|---|
| Prepared `arm_init.c` | `2c6790f4b784fa58f7cd626912000fc823b1ec5885b15eea6bb58357485320d7` |
| Recorded `arm_init.o.json` | `6ec35f1fd7a60bd333c47d0855aae90d8f4d3d8b75ce2210ac7fb2a5533e47a2` |
| Original object / baseline, 137736 bytes | `005710ec4cf797459a3b7e57dadfb4ab78d72843268c4b1c68cf28bebca911ba` |
| Candidate object, 137768 bytes | `1c18ae98e1d8331eb954147a1b0e45eeb7396ebec40abff8d7e34468eede6bbd` |
| Baseline native containing the qualified copyio increment | `229d645c81252c03f49756e23c86f8aeb604bcff87d609920b57075c67beb09f` |
| Actual target compile receipt | `1aedf7c694ab5e460dfa149411deb843ea03e421fe31d39f2d900b9ee52863fb` |
| Public three-function object gate | `007771d460b4ba1f9a67e405e59bff87b1755050231bfd93bbd5572bcd94f200` |
| Public command-equivalence check | `ef7ecea8894c7cb061e7c3be95bf1547654132ad113167b7530876838999b8ad` |

The public helper's stage-only baseline and candidate commands each match the real compile receipt element-for-element except for the owned output path. That check did not recompile either object or run a guest. Raw compile evidence, complete disassembly, original driver and input manifest are retained in `evidence/`.

## Reproduce

Use the original recorded recipe and the qualified `native-uaccess001` inputs. Paths embedded in the recipe must be accessible. Output must be a fresh scratch directory outside all prepared, source, original-object and baseline-native input directories.

```sh
python3 scripts/build_route_a_arm_init_pan.py \
  --recipe /absolute/compile-root/osfmk/DEVELOPMENT/arm_init.o.json \
  --baseline-native /absolute/native-uaccess001/kernel.fileset-input.macho \
  --filelist /absolute/native-uaccess001/native.filelist \
  --input-manifest /absolute/native-uaccess001/link-inputs-before.json \
  --output /absolute/fresh-scratch/arm-init-pan-stage \
  --stage-only
```

For an actual compile, select another fresh output directory and omit `--stage-only`. Use the normal heavy-work scheduler for that execution. A successful run records `schema=route-a-arm-init-native-pan-portable-v1` and `status=compiled-and-object-checked`; both compile commands have zero return codes and `object_gate_report` identifies the real object check. `status=staged` records planned commands only and must not be accepted as compile evidence.

This helper never performs the complete kernel link, collection mapping or boot. Integration replaces the uniquely identified original `arm_init.o`, retains the qualified copyio object, then performs the normal full link and fresh mapping. No original kernelcache or compiled kernel object is distributed in this source package.
