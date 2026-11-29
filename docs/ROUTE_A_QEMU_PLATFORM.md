# Route A: ordinary ARM64 QEMU platform increment

This increment connects the existing XNU PL011 console implementation and an
owned PL031 UTC backend to the QEMU `virt` fixture. The actual linked kernel
reached APFS root mount, loaded the owned static Mach-O init, and entered its
first user `open` system call. The recorded run then stopped while the kernel
was copying the user pathname. PID 1 return, console-open completion and a user
heartbeat remain unverified in this evidence set.

## Hardware and firmware contract

The fixture remains one Cortex-A76 CPU, GICv3, 512 MiB RAM, ordinary ARM64 and the
instruction clock `shift=0,align=off,sleep=on`. It uses the existing ArmDTPlatform
and ArmCpu implementations. The fallback ArmDT personality matches the root
`device-tree` name even though the higher-scoring ArmVirtPlatform class is absent.

| Interface | ADT or build input | Actual device |
| --- | --- | --- |
| Console | `PL011_UART=1`, `/defaults/serial-device=1`, unique UART phandle 1 | PL011 at PA `0x09000000` |
| UTC clock | `XNU_ROUTE_A_QEMU_RTC=1`, `/arm-io/rtc@1010000`, bus reg `0x01010000/0x1000` | PL031 at PA `0x09010000` |
| Bus translation | `/arm-io/ranges = <0, 0x08000000, 0x04000000>` | Exact existing QEMU MMIO window |
| Text-protection declaration | `/chosen/kernel-ctrr-to-be-enabled = LE32(0)` | No hardware CTRR lockdown is enabled by this fixture |

The RTC backend validates the fixture identity, bus window, mapping, all eight
PL031 identification bytes and control state. It uses the real IOKit memory
descriptor/map interfaces with inhibited cache, retains the mapping for kernel
lifetime, and publishes `IORTC` only after validation. The PE UTC/GMT interfaces
then read and write the device counter. Alarm interrupts remain masked; alarm
service is outside this implementation.

The CTRR property supplies a missing firmware declaration consumed by the
existing `ml_unsafe_kernel_text_init`. It initializes the original state and
allows the existing DTrace decision to run. Neither the assertion nor DTrace's
text-protection policy is changed. Generic `CONFIG_KERNEL_INTEGRITY` remains in
the actual build; that macro does not establish Apple CTRR hardware support.

## Reproduce the native increment

`build_route_a_qemu_platform.py` consumes the actual prepared compile-command
fragments and preceding VM-native link inputs. It pins the baseline, four
recipes, original objects, hook patch and production RTC source before creating
an output directory. Output inside the prepared tree, repository or any baseline
input directory is rejected, including symlink aliases and dangling outputs.

The command stages two IOKit hook overlays, the original PL011 source and the
RTC source. It compiles three unchanged baseline objects, their three feature
replacements, and the new RTC translation unit. Baseline allocated sections
must equal the existing objects byte for byte. The link replaces exactly three
filelist entries and appends the RTC object; all external definitions and named
code must remain, and this increment permits no renamed diagnostic symbols.
All actual link inputs are identified before and after linking.

Use a fresh output outside the input trees, with paths to the retained prepared
build, VM-native receipt and captured original link environment:

```sh
python3 scripts/build_route_a_qemu_platform.py \
  --compile-root "$XNU_PREPARED_OBJECTS" \
  --baseline-native "$ROUTE_A_VM_BUILD/kernel.fileset-input.macho" \
  --filelist "$ROUTE_A_VM_BUILD/native.filelist" \
  --link-recipe "$ROUTE_A_VM_BUILD/report.json" \
  --link-environment "$ROUTE_A_LINK_ENVIRONMENT" \
  --output "$ROUTE_A_PLATFORM_OUTPUT"
```

Add `--stage-only` to inspect the plan without running a compiler or linker.
The final public entry was exercised in that mode against the real inputs.
All seven compile argv arrays and the link argv match the successful actual
build, apart from explicitly owned source/output/dependency/map paths. Source
bytes match, working directories match, and all 1,069 filelist entries match
after the four owned object paths are substituted. This comparison did not
repeat the already completed target compilation or native link.

The RTC package's separate `compile_target.py` also rejects protected output
locations before creating directories. Its three failed early attempts remain
recorded: unavailable internal declarations, conflicting private prototypes,
and a missing private include. The final implementation uses declared IOKit
APIs and adds no MACH/PEXPERT private build domain.

The resulting native still needs a fresh identity map and strict fileset
emission through `build_route_a_fileset.py`, followed by the production C loader.
The actual pthread-enabled candidate adds the original `com.apple.kec.pthread`
to the selected roots. It retains its real version-zero table and normal early
KEC registration, before read-only-late pages are sealed. No late registration
hook or substitute callback table is introduced.

## Recorded validation and execution

The detailed pins and receipts are in
[`evidence/route-a-qemu-platform-20261129.json`](evidence/route-a-qemu-platform-20261129.json).
The final native SHA-256 is
`8f13f53c5840d92bbdca7099a35ee434ccdb15e5694af553649e6c0677f8b81d`.
The pthread-enabled candidate SHA-256 is
`fa7518fd78cf8d71f9fff822c861b9f00bfdf43e78ce6d5003f2f49e487e1d16`.

| Run | Observed result | Boundary retained |
| --- | --- | --- |
| 035 | Genuine XNU console output through PL011 | Host-virtual clock triggered the existing preemption-duration assertion before RTC startup |
| 036 | RTC validation/publication, UTC/calendar return, VM permission verification | Original pthread provider was not selected; native pthread assertion fired |
| 037 | Original pthread registered before late protection and its init returned; ArmDT configured | Missing CTRR declaration left the original DTrace state uninitialized |
| 038 | Original text-protection state initialized; APFS registered; `md0` selected; APFS root mount and Mach-O loading returned zero | First EL0 `open` reached native copyin; user-page access did not complete within the observation window |

Run 038 read back the selected root name `md0`, device `0x03000000` and flags 0.
The APFS callback and native mount-root return values were both zero. The real
ArmCpu return was matched to its entry stack and callee-saved registers; its
registered/GIC-ready globals were both one, with 560 actual timer interrupts
recorded at the final stop.

An earlier observer labeled another thread's shared IOService return address as
an ArmCpu return. That raw event is preserved and explicitly rejected. The
corrected observer matches the actual LR, entry SP and x19–x29, preserves pending
calls when an unrelated thread hits the same address, and associates output
pointers with the matched invocation. Offline replay of all twelve returns from
runs 036/037 accepts eleven and rejects that one misattribution. Run 038 recorded
two foreign hits before the genuine ArmCpu return.

The RTC production TU passed 51 host protocol/boundary groups and its disabled
feature guard, then compiled with the actual target recipe. Both IOKit hook
baselines and the PL011 baseline matched the existing allocated bytes. The full
native link retained all previous external/named-code definitions and 1,081
actual inputs unchanged. The entry/ADT and platform-output tests passed 65 tests.
No existing assertion, PRNG registration rule, AMFI check, trust-cache type rule,
read-only mapping or contiguous-page hint was relaxed.

## Scope of the userspace evidence

The mounted 64 MiB APFS image contains the owned ordinary ARM64 static init at
`/sbin/launchd`; it is not Apple's launchd. Its real ad-hoc CodeDirectory is
sealed, and its cdhash is carried by a separate engineering trust-cache module
after the unchanged original static module. The DEVELOPMENT kernel's existing
engineering-cache support and all observed AMFI checks remain in place.

At the first system-call entry, the saved state is AArch64 EL0, syscall 5,
`O_RDWR=2`, with a PIE-adjusted PC matching the owned program's first SVC return
site. The debugger's EL1 read of that user text returned `E14`, so this observer
correctly did not assert a complete 472-byte runtime code comparison, a PID 1
return, console-open success, or a heartbeat. The terminal native call chain
remains inside `copyinstr`/`__bcopyinstr` handling the pathname. That boundary
requires a real user-access diagnosis; no protection bypass is included here.

The retained-provider map also still contains explicitly recorded heuristic
identity categories. Structural closure and runtime progress are separate from
complete ABI proof, complete Apple userspace, or a hardware-device boot claim.
