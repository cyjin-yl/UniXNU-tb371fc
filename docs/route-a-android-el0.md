# TB371FC Android EL0 verification

On 2026-11-30 the same ordinary AArch64 executable completed successfully on the physical TB371FC under its stock Linux `4.19.157-perf+` kernel, first with normal scheduling and then with affinity masks `1` (CPU 0) and `10` (CPU 4). [Machine-readable result](evidence/route-a-android-el0-20261130.json).

| Execution | Saved-state combinations | Rejected contexts | Linux syscall returns | x18 mismatches |
| --- | ---: | ---: | ---: | ---: |
| Default affinity | 32,768 | 10 | 512 | 0 |
| CPU 0 | 32,768 | 10 | 512 | 0 |
| CPU 4 | 32,768 | 10 | 512 | 0 |

The public QARMA-64-5 known-answer result was `0xc003b93999b33765` in all three runs. The process observed `AT_HWCAP=0x119fff`, `AT_HWCAP2=0`, and 4 KiB pages. PACG was absent. The test never emits or executes a native PACGA instruction.

## What is executed

The program includes the unchanged production `pacga_qarma5.h` and extracts the production `route_a_pacga_register` and `route_a_pacga_svc` functions from the selected kernel patch. It supplies public test key material. All 32 × 32 × 32 destination/source/modifier combinations execute as normal C functions at EL0 and compare the entire resulting saved state, including aliasing, register 31, PC, SP, CPSR and the private return marker. The known-answer vector checks the algorithm; the register matrix checks operand mapping and state effects.

A separate assembly leaf places eight distinct sentinels in the actual x18 register and executes 32 `getpid` plus 32 `sched_yield` system calls per sentinel. It records the register after each call and restores the caller's original x18 before returning. These are real Linux SVC transitions. The C compilation reserves x18 with `-ffixed-x18`; no libc, dynamic loader, shared library or Android shadow-call-stack code is linked into the process.

The sources are independently authored around the existing production helper. The relevant platform conventions are documented by [Android's ShadowCallStack guide](https://source.android.com/docs/security/test/shadow-call-stack) and the [Linux arm64 nolibc syscall implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/axboe/linux/+/9955c92abe72564a49c293b1c15cd3b4f02ea6a0/tools/include/nolibc/arch-arm64.h). The QARMA source header retains its algorithm reference and provenance.

## Reproduce

Build in a development environment containing the AArch64 GNU cross compiler. Choose a new output directory outside the repository:

```sh
python3 -B scripts/route_a_android_probe/build.py --output ../android-el0-build
```

The build uses `-march=armv8-a`, a static freestanding entry point and a non-executable stack. It stores exact compiler arguments, source and compiler hashes, and the binary hash in `build.json`. A failed build retains its diagnostics.

After selecting the intended physical device with `TB371FC_SERIAL`, deploy the one executable to a dedicated temporary directory:

```sh
adb -s "$TB371FC_SERIAL" shell mkdir -p /data/local/tmp/unixnu-el0
adb -s "$TB371FC_SERIAL" push ../android-el0-build/route-a-android-el0 /data/local/tmp/unixnu-el0/
adb -s "$TB371FC_SERIAL" shell chmod 755 /data/local/tmp/unixnu-el0/route-a-android-el0
adb -s "$TB371FC_SERIAL" shell timeout 12 /data/local/tmp/unixnu-el0/route-a-android-el0
adb -s "$TB371FC_SERIAL" shell taskset 1 timeout 12 /data/local/tmp/unixnu-el0/route-a-android-el0
adb -s "$TB371FC_SERIAL" shell taskset 10 timeout 12 /data/local/tmp/unixnu-el0/route-a-android-el0
```

Android's tested `taskset` accepts hexadecimal masks. An initial `-c` invocation was rejected by that implementation and is retained separately in the private run records; it is not counted as a CPU-affinity pass.

## Scope

This establishes software QARMA and production saved-state transformation execution on the device's actual CPU cores, and x18 preservation across the stock Linux syscall path. It helps compare physical hardware with the ordinary-arm64 QEMU and UniXNU assumptions.

It does not run XNU on the physical tablet, enter the XNU PACGA SVC handler from EL0, test XNU's exception-return assembly, or initialize a production random boot key. Original Apple launchd, the full shared cache, device kernel boot and graphics remain separate work. The current PACGA return-path qualification remains the existing XNU/QEMU result until a physical XNU image exercises it.
