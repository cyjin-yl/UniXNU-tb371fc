# Route A: kexec first-light loader for the physical TB371FC

Status on 2026-12-24: **on QEMU, a packed file now makes a normal launchd boot from a RAM root that the
owner signed. Apple's system daemons stay up. WindowServer starts, finds no display, waits 30 seconds for a
Metal device and aborts** ([latest run](#a-normal-launchd-boot-up-to-windowserver-qemu-only-2026-12-24)). Their code is Apple's, but converted
for these cores and signed again, and several inputs around them are stand-ins listed there.
Nothing has been started on the tablet, and nothing here is a hardware result. The image for
the first try on the tablet has its own page: [first light](ROUTE_A_TB371FC_FIRST_LIGHT.md). The sections below
are kept in the order they were written; "no kernel yet" statements describe 2026-12-16.

Goal: one file that Linux `kexec` starts on the tablet and that enters the Route A XNU kernel, so
the first XNU output appears on the panel. Entry facts come from the
[kexec entry probe](evidence/tb371fc-kexec-entry-probe-20261216.json): EL1, MMU and caches off,
x0 = FDT, a 2 MiB-aligned address chosen by kexec, no pointer authentication, panel framebuffer at
`0x9c000000` (2944x1840, stride 11776, XRGB8888) as the only output.

## What exists

`scripts/route_a_tb371fc_hw_loader/`:

| File | Role |
| --- | --- |
| `head.S`, `loader.c`, `link.ld` | Position-independent arm64 Image stub. Sets its own stack and fault vectors, enables FP/SIMD access, invalidates the data cache over the payload destination range, copies the payload to its fixed address, verifies a checksum, paints one band per stage and branches to the XNU entry with x0 = boot_args. |
| `pack.py` | Host packer. Output = 2 MiB stub slot + 4 KiB descriptor + payload (flat XNU image, then boot_args with the Apple device tree inside). |
| `qemu_check.py` | Starts a packed file on QEMU's `tb371fc` board the way kexec would and saves CPU state and a framebuffer PNG. |

The packer reuses the QEMU builders (`probe_route_a_loader.strict_kernel`,
`probe_route_a_qemu_entry.make_boot_args`, `route_a_tb371fc_boot.make_adt`,
`route_a_qemu_platform.boot_command_line` / `boot_addresses`). They were parametrised, not forked:
`make_adt(hardware_ram_base=...)` and a second admitted video description `HW_BOOT_VIDEO`.

### Layout

| Item | Value |
| --- | --- |
| RAM given to XNU | `0xc0000000` + `--ram-size` (default 2 GiB; the real block is 7 GiB, to `0x27fffffff`) |
| Kernel physical base | `0xc0000000` + low 21 bits of the kernel's virtual base (`0xc0004000` for the current link base) |
| boot_args | next 2 MiB boundary after the image; device tree at +`0x1000`; `topOfKernelData` right after |
| Boot video | base `0x9c000001` (bit 0 = physical), 2944x1840, stride 11776, depth 32 |
| Default command line | `-v debug=0x14e -noprogress armcpu-skip-gic=1 vc-text=1` |

The kernel is physically relocatable: the same candidate already runs at `0x50004000` (virt) and
`0x90004000` (tb371fc) in QEMU, and the builders only require equal low 21 bits. Everything below
`0xc0000000` (hyp, firmware, the framebuffer) is outside XNU's RAM window.

### Device tree and early MMIO

The tree is still the QEMU-reviewed synthetic tree with the eight CPUs added, not a real description of the
tablet. Hardware differences, all deliberate:

- **No UART node and no `serial-device`.** A GENI access to an unclocked QUP block can hang; the QUP
  clock state after kexec is unknown. The default command line has no `serial=`.
- **Root `compatible` is `lenovo,tb371fc-first-light`.** The Stage 6 board layer
  (`RouteATb371fcBoardHwInitialize`, called from `IOKitInitializeTime`) matches `lenovo,tb371fc`
  exactly and would write the real GCC clocks, TLMM pins and I2C devices. No hardware run has
  reviewed that, so the first-light tree does not match it.
- `dram-base` / `dram-size` name only the `0xc0000000` window.

What XNU is expected to touch early with this tree (from reading the source, not observed on
hardware): system registers; the GICv3 distributor `0x17a00000` and redistributor `0x17a60000`
(always-on, used by Linux on the tablet); the architectural timer; the framebuffer RAM.

## What was verified, and where

| Check | Where | Result |
| --- | --- | --- |
| Layout, boot_args fields, video, command line, device tree contents, packed header and descriptor | host, `tests/test_route_a_tb371fc_hw_loader.py` (3 tests) | pass |
| Stub with a synthetic Mach-O whose entry is `b .` | QEMU 11.1.3 `tb371fc` board (`/home/user/qemu-build`), loaded at `0x93200000`, 3 GiB RAM, framebuffer at `0x9c000000` | PC = `0xc0006000` (the entry), x0 = `0xc0200000` (boot_args), EL1h; destination bytes equal the payload; 5 bands, 942,080 non-zero pixels |
| Real XNU kernel through the loader | QEMU | **not run: no kernel binary yet** |
| Anything | physical tablet | **not run** |

QEMU differs from the tablet: it enters at EL2 (the stub's EL2 drop runs there and never on the
tablet), models no caches (the invalidation loop is unverified), has no hypervisor or secure
firmware, and its devices always answer.

## Building the file

```sh
python3 scripts/route_a_tb371fc_hw_loader/pack.py \
  --kernel /path/to/mach.development.bcm2837.unstripped \
  --output /path/to/xnu-tb371fc-hw.img --report /path/to/xnu-tb371fc-hw.json
python3 scripts/route_a_tb371fc_hw_loader/qemu_check.py \
  --qemu /path/to/qemu-system-aarch64 --image /path/to/xnu-tb371fc-hw.img \
  --output /path/to/new-dir --seconds 60
```

Needs `aarch64-linux-gnu-gcc`/binutils. The kernel must be the macos27 `--native-gicv3` build:
only that profile carries the `vc-text=1` console. Kernel build steps are in
[ROUTE_A_TOOLCHAIN.md](ROUTE_A_TOOLCHAIN.md), [ROUTE_A_KERNEL_BUILD.md](ROUTE_A_KERNEL_BUILD.md) and
[ROUTE_A_FIRST_KERNEL_BUILD.md](ROUTE_A_FIRST_KERNEL_BUILD.md). The plain builder output uses
public sources only. Going further than its first stop needs inputs this work did not fetch: Apple
corecrypto source (Apple's internal-use licence) for the crypto provider, and Apple kexts and
userland from an IPSW for the fileset and root volume.

## Running it on the tablet

From the Linux 6.12 shell, with the same precondition as the probe (all cpufreq policies set to
`performance`, otherwise `kexec -e` fails to offline CPU7):

```sh
for p in /sys/devices/system/cpu/cpufreq/policy*; do echo performance > $p/scaling_governor; done
kexec -l xnu-tb371fc-hw.img --dtb /sys/firmware/fdt
kexec -e
```

Nothing is written to storage. Every hang is recovered by a forced reboot (hold power).

### What the panel should show

Bands are 64 rows tall, full width, stacked from the top:

| Band | Colour | Meaning when it is the last one drawn |
| --- | --- | --- |
| 1 | blue | stub entered at EL1; descriptor rejected or load overlap if red follows |
| 2 | yellow | descriptor accepted; hang here = cache invalidation |
| 3 | orange | invalidation done; no cyan after it = the first MiB of the copy |
| 4 | cyan | grows with each MiB copied; complete = copy done; red after it = checksum mismatch |
| 5 | green | grows with each MiB checked; complete = payload verified; XNU was entered next |
| 6 | red | the stub refused to continue (see the band above it) |
| 7 | magenta | a fault while the stub's vectors were still installed, i.e. very early in XNU with the MMU off. The three rows of squares below it are `ESR_EL1`, the instruction's offset in the stub and `FAR_EL1` |

Five bands and nothing else means XNU was entered and stopped before its console came up. The
console is created in `PE_init_iokit`, after VM and scheduler start; a panic before that point
draws nothing. After that point `vc-text=1` replaces the bands with kernel text, and with
`debug=0x14e` a panic is written to the screen.

## Known risks (inferred, none observed on hardware)

- **Stale cache lines.** The stub drops D-cache lines over the payload destination range with `DC IVAC`. If the
  hypervisor traps it, the tablet stops at the yellow band.
- **kexec placement.** If kexec loads the file inside the destination range the stub stops with
  blue + red. Last time kexec chose `0x93200000`.
- **GIC groups.** The native GICv3 code routes the timer as Group 0/FIQ. With secure firmware
  present, non-secure writes to Group 0 configuration are normally ignored, so the timer may never
  fire or arrive as IRQ. Expect a possible stall once XNU waits on a timer.
- **Hypervisor.** The tablet runs under Qualcomm's hypervisor at EL2; which EL1 timer and system
  registers it permits is known only for what Linux uses.
- **Watchdog.** If Linux armed the APSS watchdog before kexec, the tablet resets by itself after
  the timeout. Check `/sys/class/watchdog/` first.
- **`vmm-present`.** 0 for the tablet and its full QEMU model since 2026-12-31. It was 1, kept from the early QEMU tree, and
  `bluetoothd` then logged `Bluetooth is running inside a Virtual Machine, so skipping chip initialization`.

## Remaining blockers to a real boot

1. A kernel binary, then the QEMU run of the packed file (first honest "stops at X").
2. A real device tree: memory map of all RAM blocks, all 8 CPUs, PSCI, real interrupt routing.
3. Interrupt/timer delivery under the tablet's secure firmware and hypervisor.
4. SMP start through PSCI on the tablet (works in QEMU).
5. Storage and root (UFS with real clocks/PHY), crypto provider, kext set, userland.
6. Reviewed hardware access for the board layer before the tree may say `lenovo,tb371fc`.

## Handoff state (2026-12-17, Asia/Shanghai)

Nothing in this section was run on the tablet. No XNU kernel binary exists
yet, so there is still no file to hand to `kexec`.

- Loader, packer, QEMU check and tests are on branch
  `claude/loving-albattani-29n7oo` (PR #167). Verified only as listed under
  "What was verified, and where": host tests, and the stub on the QEMU board
  with a synthetic payload.
- The entry conditions the loader assumes were measured on the tablet with
  `scripts/route_a_tb371fc_hw_entry_probe/`
  ([readings](evidence/tb371fc-kexec-entry-probe-20261216.json)).
- Kernel build, in the cloud container only, work directory
  `/home/user/route-a-hw-work` (**not persistent**: it disappears with the
  container and must then be redone from the documented steps):
  - pinned sources fetched as bare repositories under `sources/`
    (`unixnu.git` at `8542980d…`, `xnu.git` at `ac9718fb…`);
  - host components (cctools, mig, iig, lzfse) built; kernel inputs staged
    for the `macos27` profile with `--native-gicv3`;
  - the custom Clang build was at 2731 of 3136 ninja steps when the session's
    worker restarted and killed it. Two attempts to resume were refused with
    `source, host tool or configuration identity changed`; the cause was the
    resume command itself, which omitted `--prefix
    /home/user/route-a-hw-work/toolchain --host-cc /usr/bin/clang --host-cxx
    /usr/bin/clang++` and so described a different configuration. With the
    original arguments the build resumed incrementally (406 steps left) on
    2026-12-16 20:50 UTC. The resume guard was never bypassed;
  - after `toolchain-work/state.json` reports the Clang verified:
    `prepare_route_a_toolchain.py host-tools …` and then
    `run_route_a_kernel_build.py run --work-dir kernel-build
    --toolchain-work toolchain-work`, as in
    [ROUTE_A_FIRST_KERNEL_BUILD.md](ROUTE_A_FIRST_KERNEL_BUILD.md). The
    `host-tools` step insists on running inside a container; a local Docker
    image with the work directory bind-mounted was used for that. These two
    steps have **not** been run yet.
- Then: `scripts/route_a_tb371fc_hw_loader/pack.py --kernel <built Mach-O>
  --output <file>`, `qemu_check.py` on the result, and only then the tablet,
  with the kexec procedure in TB371FC-6.12
  `docs/research/direct-abl-handoff-20261217.md` (cpufreq policies to
  `performance` first; a failed or hung attempt needs a forced reboot and
  writes nothing to storage).

Expected first hardware outcome, stated as expectation and not as a result:
the five stage bands from the loader, then either XNU video-console text or
nothing further if the kernel stops before `PE_init_iokit` creates the
console.

## First real XNU through the loader (QEMU only, 2026-12-16 21:05 UTC)

The Route A kernel build finished in the session container (`macos27` profile,
`--native-gicv3`, 1107 objects, no undefined symbols; stripped Mach-O
`mach.development.bcm2837` sha256 `bd2ce1bf…51c6d25`, 17.86 MB). Packed with
`pack.py` it gives a 23,072,768-byte kexec file (sha256 `a930bd9f…dc33b928`):
kernel base 0xc0004000, entry PA 0xc0537008, boot_args 0xc1400000, ADT
0xc1401000 (10,236 bytes). The top-level `kernel_compiled`/`kernel_linked`
flags in the build report stay false by design; `board_provider.kernel_linked`
is true.

Observed on QEMU's `tb371fc` board with `qemu_check.py` (20 s): XNU runs through
pmap/VM, zones, scheduler, IPC and `PE_init_iokit`, takes the panel as a verbose
text console (Darwin banner, zone map, IONVRAM lines), and panics about 1.23 s
into kernel time: instruction fetch abort at pc 0, lr `_read_random+0x38`
(ESR 0x86000005). Frame chain: `kernel_bootstrap_thread` →
`kernel_startup_initialize_upto(STARTUP_SUB_EARLY_BOOT)` →
`exe_boothash_salt_generate` → `read_random` → `blr` NULL.

Cause: `prng_funcs.refresh` is NULL because nothing calls
`register_and_init_prng`; the build has no corecrypto provider. This is the
"first stop" predicted above and is not a loader or ADT fault. Everything
after `read_random` is unobserved.

This is a QEMU result. On the tablet the same file has not been started; QEMU
enters at EL2, models no caches, and its GIC and timer always answer.

`qemu_check.py` now quotes the `pmemsave` path (an absolute path was parsed by
the monitor as a division and no framebuffer was saved).

## Past the PRNG: source CoreCrypto kernel, stop at Image4 (QEMU only, 2026-12-16 21:40 UTC)

No new PRNG was written. The repository already has a reviewed route for this stop
([ROUTE_A_MACOS_CORECRYPTO.md](ROUTE_A_MACOS_CORECRYPTO.md)): link the real source CoreCrypto
provider, whose start routine runs the POST and calls `register_and_init_prng`. That chain was run
on top of the same kernel build, with the scripts at the build's `repository_base_commit`
(`6ceb96b2…`), inside the same container:

| Step | Result |
| --- | --- |
| `sosetta_runtime/build_macho_rt.py` | `libsosetta_rt.a`, sha256 `b643fa3b…9a451b78`, 0 FP/SIMD instructions |
| `build_route_a_macos_runtime.py` | `linked-and-validated`; the bootstrap relink was byte-identical first; kernel `3c375f3e…881b37031` |
| `build_route_a_macos_platform.py` | `archives-built` (ArmDTPlatform `417ff95d…`, ArmCpu `5f370269…`); needs Capstone 5.0.6 |
| `build_route_a_macos_corecrypto.py` | `provider_built_linked_loaded`, 529 C units; kernel 23,179,232 bytes, sha256 `dca82f49…64cf8df5` |

The CoreCrypto source archive is not downloadable as a GitHub tarball from this container, but
`git archive --format=tar --prefix=corecrypto-2023-<commit>/ <commit> | gzip -n` on a clone of the
pinned commit gives the pinned archive digest `fd04cb46…de7e688f`.

Packed with `pack.py` (default command line, 2 GiB window): 27,267,072 bytes, sha256
`5da28688…7f39602c`; entry PA 0xc0551008, boot_args 0xc1800000, ADT 0xc1801000.

Observed on QEMU's `tb371fc` board, `qemu_check.py --clock-mode instruction-1ns`, 40 s:

- the panel console shows `corecrypto_kext_start`, every `fipspost_post` line `PASSED`,
  `all tests PASSED (491 ms)`, `corecrypto_kext_start completed successfully`, then IONVRAM,
  the VM swap threads and `Security policy loaded: Guarded vnode policy (vnguard)`;
- then `panic(cpu 0 caller 0xfffffff0078d207c): image4 interface not available
  @kern_trustcache.c:559`. Frames: `kernel_bootstrap_thread+0x3b0` →
  `trust_cache_runtime_init+0xac` → `panic`.

So `read_random` now works and EARLY_BOOT completes. The new stop is the one the CoreCrypto
document already records for this kind of kernel: nothing registers an Image4 interface. The
repository's answer to it is the fileset route with Apple's own AppleImage4 from the 26C5035r
kernel collection (startup increment, fileset relink and emission); that needs Apple inputs that
are not on this machine and is not a loader or ADT gap.

`--clock-mode` is new in `qemu_check.py`. With the default host clock the same file panicked
earlier, at places that changed from run to run: `Interrupts held disabled for too long` in the
first FIQ after EARLY_BOOT, and once a preemption-disable measurement panic in `sched_startup`.
Both are the development kernel's time checks tripping on TCG speed. The earlier bootstrap run
(previous section) used the host clock and happened not to hit them.

Still QEMU only. Inferred for the tablet, not observed: the POST runs with interrupts masked, so
the same time checks depend on how fast the tablet's cores run the C-only provider. The ADT already
gives `timebase-frequency` 19.2 MHz, the value measured on the tablet.

## Past Image4: kernel collection through the loader (QEMU only, 2026-12-22)

The owned-root path never replaced Image4: it links Apple's own AppleImage4 and AMFI, converted to
ordinary pointers, into one `MH_FILESET` collection
([ROUTE_A_MACOS_SECURITY_REGISTRATION.md](ROUTE_A_MACOS_SECURITY_REGISTRATION.md)). The same tools
work here unchanged, so no Image4 stand-in was written. A source stub would also have had to supply
an AMFI interface, because `trust_cache_runtime_init` requires both. Two changes were needed:

- `pack.py` accepts an ordinary-pointer collection as `--kernel`, using the geometry checks of
  `load_route_a_fileset.py`. It refuses arm64e collections and any authenticated pointer.
- The first-light device tree declares `/chosen/kernel-ctrr-to-be-enabled = 0`, as the QEMU native
  device tree already does. The SoC has no Apple CTRR engine.

| Run | Collection roots | Where it got |
| --- | --- | --- |
| 1, 400 s | AppleImage4, AMFI | Both register and trust-cache initialization passes; panic `pthread kernel extension not loaded` (`pthread_shims.c:319`) |
| 2, 560 s | plus `com.apple.kec.pthread` | Panic `_unsafe_kernel_text_initialized` (`machine_routines.c:3691`), the missing CTRR declaration |
| 3, 900 s | same, with the declaration | No panic. Loopback interface attached, then `Waiting on … IOMedia … Apple_HFS`: no root device exists |

Each run was done once, with `--clock-mode instruction-1ns`. Every run spends 30 guest seconds in
`IOKitInitializeTime`, because no driver publishes `IORTC`. Before that deadline the console looks
stuck after `IOCPUInterruptController: not registry member`; a 90 s run ended there.
Digests and console lines: [evidence](evidence/route-a-tb371fc-hw-loader-image4-20261222.json).

**What this does not show.** No Image4 manifest or signature was evaluated; only registration
happened. AppleImage4 reported that it cannot read its nonce slots. There was no trust cache, and
AMFI reported developer mode as force enabled. Root mount and userspace were not reached.

**The packed file now contains Apple code** (144.7 MB). Like the kernel, it must stay out of the
repository and must not be shared. Loaded at `0x93200000` it ends at `0x9bc01000`, 4 MiB below the
framebuffer. (Correction: until the next section `qemu_check.py` really loaded files 2 MiB higher
than it reported, so these runs had only 2 MiB to spare. None of them overlapped the panel.)

### Commands

`$S` is a checkout at the kernel build's `repository_base_commit`, `$W` the build work directory,
and `$R` this checkout. `$KC` and `$MANIFEST` are the two pinned inputs from the
[provider input receipt](evidence/route-a-macos-provider-input-20261204.json). The first three
commands run in the kernel build container with the packages of `requirements-route-a.txt`.

```sh
python3 $S/scripts/build_route_a_macos_startup.py --build-root $W/kernel-build \
  --build-report $W/chain/corecrypto/report.json --loader-sources $W/chain/loader-src \
  --nm /usr/bin/llvm-nm --with-amfi-stack --with-vm-hint --output $W/chain2/startup
python3 $S/scripts/relink_route_a_fileset.py --build-report $W/chain2/startup/report.json \
  --output $W/chain2/native
python3 $S/scripts/build_route_a_macos_fileset.py --native-report $W/chain2/native/report.json \
  --kernelcache $KC --build-manifest $MANIFEST --xnuprelink $W/chain2/XnuPrelink \
  --loader-sources $W/chain/loader-src --root com.apple.security.AppleImage4 \
  --root com.apple.driver.AppleMobileFileIntegrity --root com.apple.kec.pthread --early-amfi \
  --output $W/chain2/collection-pthread
python3 $R/scripts/route_a_tb371fc_hw_loader/pack.py \
  --kernel $W/chain2/collection-pthread/kernelcache.macos.plain.macho \
  --output $W/hw-pack/NEW.img --report $W/hw-pack/NEW.json
python3 $R/scripts/route_a_tb371fc_hw_loader/qemu_check.py --qemu $QEMU \
  --image $W/hw-pack/NEW.img --output $W/hw-pack/NEW-run \
  --clock-mode instruction-1ns --seconds 900
```

XnuPrelink is commit `34c80648` with the five patches in the order given in
[ROUTE_A_FILESET_PIPELINE.md](ROUTE_A_FILESET_PIPELINE.md#inputs-and-fixed-source-preparation).

A first line of output on the tablet needs none of this: the 27 MB file of the
previous section already writes to the panel before its Image4 stop in QEMU, contains no Apple
kext, and is the simpler file to try first.

## Root and owned PID 1 (QEMU only, 2026-12-22)

The approach is the one that already worked on the other QEMU path
([Stage 3](ROUTE_A_MACOS_STAGE3_APFS_EL0.md)), and the init built here is byte for byte the same file.
The root is smaller, and the trust cache omits the Apple module that Stage 3 kept in front. Four things were needed on the loader path:

- **Storage and APFS providers.** `--root com.apple.filesystems.apfs` adds Apple's APFS and, through
  its dependencies, IOStorageFamily to the collection. The collection size does not change.
- **RAM disk and trust cache.** `pack.py --ramdisk --trust-cache` places them after boot_args and
  names them in `/chosen/memory-map`. `make_root.py` builds both. The root is a 3 MiB volume, because
  only about 4 MiB are free between the packed file and the framebuffer.
- **PAN.** The kernel build compiles PAN handling out. Without it, the init's first system call
  (`open("/dev/console")`) faults forever in `copyinstr`: ESR `0x9600000f`, with PAN set in SPSR.
  `build_route_a_macos_startup.py --with-native-pan` recompiles `copyio.c` and `arm_init.c`,
  unmodified, with their existing PAN code. This is the fix from Stage 3, now built by the public
  scripts and checked in the emitted instructions.
- **An overlap check.** The stub compares its own range and the destination with the framebuffer
  before it paints anything. On an overlap it draws only the red band, without the blue one.

The check paid off at once. The first file with a root stopped on a lone red band: QEMU moves an arm64
Image whose `text_offset` is 0 up by 2 MiB, so the file ran into the panel. `qemu_check.py` now
compensates, and `--load-address` is where the file really starts.

### Runs

All with `--clock-mode instruction-1ns`; the file is at `0x93200000` except in the overlap run (`0x93400000`).

| Run | Difference | Where it got |
| --- | --- | --- |
| Final configuration, 4 runs (116 to 400 s) | none; the same file each time | Root mounted, init runs as PID 1. The 400 s run printed 20 heartbeats over 85 system calls; no panic in any run |
| 1 run | kernel without the PAN increment | Root mounted, init entered EL0, endless fault in its first system call |
| 1 run | trust cache names another hash | Root mounted, then AMFI rejects the init and the kernel panics |
| 1 run | file over the panel | Red band only; XNU not entered |

The last console lines of the final configuration:

```text
load_init_program: attempting to load /sbin/launchd
ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001
ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001
```

`qemu_check.py --kernel` decodes these lines from the framebuffer with the kernel's own font.
QEMU's exception log independently shows the system calls arriving from EL0.
Digests and details: [evidence](evidence/route-a-tb371fc-hw-loader-root-20261222.json).

### What is stood in for, and what this does not show

- **Init.** `/sbin/launchd` is the project's 472-byte probe, which prints and sleeps. Apple's dyld,
  launchd and shared cache were not used.
- **Trust cache.** One module with one entry, the init's own hash. XNU loads the first module as the
  static trust cache, so it sits where Apple's would be. The check itself is real: with another hash
  in that module, AMFI refuses the init and the kernel panics (`unexpected SIGKILL of launchd`).
- **Root.** An unsealed volume without a role in RAM. No seal, snapshot or Image4 manifest was
  verified. UFS was not touched, and nothing persists.
- **Clock.** No `IORTC` provider exists, so boot still waits 30 guest seconds and the date is wrong.
- **Hardware.** Nothing ran on the tablet.

### Commands

Variables as in the previous section. `$APFS` is the patched writer from
[its README](../scripts/route_a_apfs_writer/README.md). `$R` replaces `$S` in the first three commands,
because the PAN increment is new; those scripts are otherwise unchanged since `$S`.

```sh
python3 $R/scripts/build_route_a_macos_startup.py --build-root $W/kernel-build \
  --build-report $W/chain/corecrypto/report.json --loader-sources $W/chain/loader-src \
  --nm /usr/bin/llvm-nm --with-amfi-stack --with-vm-hint --with-native-pan --output $W/chain2/startup-pan
python3 $R/scripts/relink_route_a_fileset.py --build-report $W/chain2/startup-pan/report.json \
  --output $W/chain2/native-pan
python3 $R/scripts/build_route_a_macos_fileset.py --native-report $W/chain2/native-pan/report.json \
  --kernelcache $KC --build-manifest $MANIFEST --xnuprelink $W/chain2/XnuPrelink \
  --loader-sources $W/chain/loader-src --root com.apple.security.AppleImage4 \
  --root com.apple.driver.AppleMobileFileIntegrity --root com.apple.kec.pthread \
  --root com.apple.filesystems.apfs --early-amfi --output $W/chain2/collection-pan
KERNEL=$W/chain2/collection-pan/kernelcache.macos.plain.macho
python3 $R/scripts/route_a_tb371fc_hw_loader/make_root.py --apfs-tool $APFS --output $W/root1
python3 $R/scripts/route_a_tb371fc_hw_loader/pack.py --kernel $KERNEL \
  --ramdisk $W/root1/root.raw --trust-cache $W/root1/TrustCache.bin \
  --command-line "-v debug=0x14e -noprogress rd=md0 launchdsuffix=release" \
  --output $W/hw-pack/root.img --report $W/hw-pack/root.json
python3 $R/scripts/route_a_tb371fc_hw_loader/qemu_check.py --qemu $QEMU --kernel $KERNEL \
  --image $W/hw-pack/root.img --output $W/hw-pack/root-run --clock-mode instruction-1ns \
  --until "HEARTBEAT getpid=0x" --seconds 600
```

A kernel that loops on faults writes about 2 GB of `exceptions.log` per minute; do not leave such a
run unattended.

## Apple's dyld and launchd (QEMU only, 2026-12-22)

### Where the file loads now

The collection (142 MB) with a 64 MiB root makes a 212 MB file. The tablet's own memory map leaves
these places for it:

| Place | Free | Verdict |
| --- | --- | --- |
| `0x90500000` to the panel at `0x9c000000` | 187 MiB | too small |
| `0x9e400000` to `0xafcc1000` | 280 MiB | fits, but Android's kernel sits inside it |
| above XNU's 2 GiB window, `0x140000000` to `0x1f8c00000` | 2.9 GiB | **used** |

- `HW_RESERVED` in `route_a_qemu_platform.py` lists the reserved ranges. The panel, firmware memory
  and the payload destination are all outside the chosen place, and XNU never owns it.
- **On the tablet** `kexec` picks the address itself. Its `--mem-min` and `--mem-max` limit that choice;
  this was read in the kexec-tools 2.0.30 source, not tried. `pack.py` reports the two values.
- **In QEMU** `qemu_check.py` loads at `0x140000000` with 4 GiB of RAM and refuses every reserved range.
- **A UFS root was not chosen.** It needs working UFS clocks and PHY in XNU, which no hardware run has
  shown, and it would have to be written to a tablet partition.

### What it took

- **Kernel, `--with-launchd`.** Three patches from Stages 4 and 5: 39-bit user addresses
  (`libsystem_malloc` reserves memory above the old limit), the public lockdown sysctl that launchd reads
  before its first spawn, and the software `IOAESAccelerator`. Eight files are recompiled for the first patch
  and one for each of the others. In all other files `VM_KERNEL_STRIP_PTR` still masks user pointers to 38 bits.
- **Kexts.** The 13 roots of Stage 5, which bring in 25 kexts.
- **Device tree, `--placeholder-boot-policy`.** `/chosen/boot-manifest-hash` and `/chosen/asmb`, without
  which Apple's Image4 kext does not finish.
- **Root.** `make_launchd_root.py` takes 67 Apple files (dyld, launchd, xpcproxy, four tools and
  their libraries) from the restore RAM disk of build 26C5035r. Sosetta replaces the instructions these
  cores lack (`pacga` becomes a call into the kernel), and each file gets a new ad-hoc signature. The code hashes of the files that Stages 4 and 5
  recorded are the same here.

No debugger was attached at any point.

### Runs

All with `--clock-mode instruction-1ns` and the file at `0x140000000`.

| Run | Difference | Where it got |
| --- | --- | --- |
| Final configuration, 6 runs (400 to 1200 s) | none; the same file each time | launchd starts `id`, `uname`, `sysctl` and `ls`; all four exit with 0; no panic in any run. Four runs also kept the tools' output; in the other two it had scrolled away before the panel was read |
| 1 run | without the boot policy nodes | Panic in Apple's Image4 kext: `unable to initialize magazine` |
| 1 run | kernel and kext set of the previous section | dyld and launchd start, then a system call in libignition never returns |

The tools' own output, read from the panel:

```text
Darwin localhost 25.5.0 Darwin Kernel Version 25.5.0: Wed Dec 16 20:59:57 UTC 2026; root:ios-obj/DEVELOPMENT_ARM64_BCM2837 arm64
kern.ostype: Darwin
hw.memsize: 2147467264
uid=0 gid=0 groups=0
-rwxr-xr-x   1 0  0  71088 Jan  1 00:00 ls
```

The last lines on the panel, shortened:

```text
(system/org.route-a.ls [4]) <Notice>: exited due to exit(0), ran for 2216ms
(system/org.route-a.ls [4]) <Notice>: service state: not running
(system) <Notice>: removing child: pid/4
```

After that the kernel is idle and launchd waits for events. The panel scrolls, so
`qemu_check.py --panel-history` keeps every line that was ever on it.
Digests and details: [evidence](evidence/route-a-tb371fc-hw-loader-launchd-20261222.json).

### What is stood in for, and what this does not show

- **AES.** In this run the `IOAESAccelerator` was a software placeholder: it XORed the data and reported success; nothing
  encrypted with it is secure. Since 2027-01-01 the source refuses every operation instead ([list](ROUTE_A_STAND_INS.md)).
- **Boot policy.** The manifest hash is the digest of a fixed text, not of a manifest. The policy allows an
  unauthenticated root. No Image4 manifest or signature was verified.
- **Signatures.** The trust cache lists our new hashes and takes the place of Apple's static one. Apple's own
  signatures on these files were not checked by the running system.
- **Jobs.** The four launchd jobs are ours. No Apple daemon runs: launchd reports that it has no task-access
  server, and lookups for `notifyd` and `opendirectoryd` fail.
- **Root.** An unsealed RAM volume, no shared cache, no data volume. Nothing persists.
- **Clock.** Still no `IORTC` provider: a 30 guest-second wait and a 1970 date.
- **Hardware.** Nothing ran on the tablet, and `kexec` has not been tried with a file at this address.

### Commands

Variables as before. `$DMG` is the restore RAM disk of the pinned build (`BuildManifest.plist` names it),
fetched with `scripts/route_a_rootfs/fetch_member.py`; `$DMG_SHA256` is in the evidence. `$SOSETTA` is the
CLI of [`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta) (`cargo build --release -p sosetta-cli`, pinned in `upstream/sources.lock.json`), and `$PACGA` the kernel of the `startup-pan` build. The first two
kernel commands are those of the previous section with `--with-launchd` added, writing `startup-launchd` and
`native-launchd`.

```sh
python3 $R/scripts/build_route_a_macos_fileset.py --native-report $W/chain2/native-launchd/report.json \
  --kernelcache $KC --build-manifest $MANIFEST --xnuprelink $W/chain2/XnuPrelink \
  --loader-sources $W/chain/loader-src --early-amfi \
  $(for r in security.AppleImage4 security.Image4 iokit.IOCryptoAcceleratorFamily \
      driver.AppleMobileFileIntegrity kec.pthread iokit.IOStorageFamily filesystems.apfs \
      AppleFSCompression.AppleFSCompressionTypeZlib AppleFSCompression.AppleFSCompressionTypeDataless \
      kec.Libm security.sandbox security.quarantine AppleSystemPolicy; do echo "--root com.apple.$r"; done) \
  --output $W/chain2/collection-launchd
KERNEL=$W/chain2/collection-launchd/kernelcache.macos.plain.macho
python3 $R/scripts/route_a_tb371fc_hw_loader/make_launchd_root.py --image $DMG --image-sha256 $DMG_SHA256 \
  --apfs-tool $APFS --sosetta $SOSETTA --pacga-kernel $PACGA --output $W/launchd-root
python3 $R/scripts/route_a_tb371fc_hw_loader/pack.py --kernel $KERNEL \
  --ramdisk $W/launchd-root/root.raw --trust-cache $W/launchd-root/TrustCache.bin --placeholder-boot-policy \
  --command-line "-v debug=0x14e -noprogress rd=md0 launchdsuffix=release ignition_level=0 ignition_force_dylib_root=rootfs" \
  --output $W/hw-pack/launchd.img --report $W/hw-pack/launchd.json
python3 $R/scripts/route_a_tb371fc_hw_loader/qemu_check.py --qemu $QEMU --kernel $KERNEL \
  --image $W/hw-pack/launchd.img --output $W/hw-pack/launchd-run --clock-mode instruction-1ns \
  --panel-history 5 --seconds 420
```

The packed file and the root contain Apple code. They must stay out of the repository and must not be shared.

Next: an interactive session. The first-light tree has no UART or keyboard, so nothing can type into a
shell yet; [Stage 5B](ROUTE_A_MACOS_STAGE5B_GENI_UART_BASH_SYSLOGD.md) used the GENI UART, which this tree
leaves out until its clocks on the tablet are known.

## A normal launchd boot up to WindowServer (QEMU only, 2026-12-24)

`rd=md0` puts Apple's launchd into its restore mode, where it refuses event streams and task ports to most
daemons. This section replaces it with `rootdev=md0` and a root that the owner signed.

### Result

| Service | State after the boot settles |
| --- | --- |
| launchd | normal boot; its boot tasks run, the optional ones that this root lacks are skipped |
| syslogd, logd, logd_helper, notifyd, cfprefsd, distnoted, fseventsd, dirhelper, UserEventAgent | running, first process still there at guest second 165 |
| configd, opendirectoryd, usermanagerd, securityd, diskarbitrationd, launchservicesd, coreservicesd, runningboardd, hidd | running, first process still there at guest second 165 |
| WindowServer | starts, then aborts after 31 seconds, again and again. Its log: `Server is starting up`, `initialization complete`, `we are headless`, `Metal device initially absent.`, `No suitable Metal devices present after 30 seconds.` |
| taskgated, trustd, lsd, secinitd, xpcroleaccountd | loaded, not asked for yet |

`log show` answers with the unified log of all of them. Digests, log lines and the state list are in the
[evidence](evidence/route-a-tb371fc-services-20261224.json).

**What WindowServer lacks is a Metal device.** The abort is in SkyLight's `WSSystemCanCompositeWithMetal`, called from
`WSCompositorActivateDefault`. This confirms by a run what the [graphics page](ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md) had
read from the code on 2026-12-09: the arm64 WindowServer has no software fallback. It also has no display service
(`IOMobileFramebuffer`), but it does not stop for that. The commit that added `machine_uuid.cpp` says that WindowServer
completes its first start; that was written before the 30 seconds were over and is wrong.

### What it took

Each row was found from the guest's own log or from the stopped guest, and fixed at its cause.

| Seen | Cause | Fix |
| --- | --- | --- |
| launchd in restore mode | `rd=md0` | `rootdev=md0`; the kernel checks every block against the owner's signed manifest before the root is mounted (`route_a_owner_ram_root/`) |
| configd, opendirectoryd, trustd, WindowServer cannot be linked | their libraries exist only in the dyld shared cache | a trimmed shared cache, next section |
| logd, securityd: illegal instruction in `objc_msgSend` | the cache has 35 copies of it, one per code region; no image names them as a dependency, so they were not converted | the cut keeps and converts them all |
| kernel panic by opendirectoryd: no `/var/db/dslocal/nodes` | a RAM root has no data volume filled by Apple's installer. No process may write there with System Integrity Protection on | the root builder lists what it takes from `/System/Library/Templates/Data`, and the kernel copies it before launchd starts |
| opendirectoryd: NULL number formatter | ICU's data file `/usr/share/icu/icudt78l.dat` was missing | `--tree /usr/share/icu` |
| WindowServer, distnoted, `id` wait for ever | all wait for opendirectoryd, which waits in `gethostuuid`. XNU makes `IOPlatformUUID` from an Apple chip number | the kernel publishes a UUID of our own (version 8), made from the signed root volume's UUID. It is not an Apple identifier and does not look like one of Apple's |
| logd_helper aborts | it opens `Dyld.framework` at run time | `sosetta cache-cut --image` for libraries that are opened by name |
| securityd: `load cssm failed` | cached frameworks had no `Resources` link | the root builder adds it |
| diskarbitrationd exits with 70: `could not create mount point folder` | `/Volumes` was missing and read-only | a memory volume there |
| WindowServer exits with 1: `IOHIDSystem not found` | IOHIDFamily was not in the kernel collection | `--root com.apple.iokit.IOHIDFamily`; IOSurface was added in the same step |

### The trimmed shared cache

The cache of build 26C5035r has 82 files and 7.2 GB. A root in RAM must stay near 1 GB, because it shares XNU's
2 GiB window with the running system. Taking single libraries out of a cache would mean undoing dyld's work on them. So
`sosetta cache-cut` (in `cyjin-yl/sosetta`, replacing the retired Python trimmer) keeps every address and offset, and turns the parts of images that the chosen programs do not
load into holes. A hole costs nothing in the APFS root.

1. `cut` follows the load commands of the programs, punches the holes, and corrects slide info and page hashes. 537 of
   4,142 images stay.
2. `sosetta cache-translate --pacga-policy qarma5-svc-v1` converts the code of the kept images.
3. `seal` drops symbol names, and signs each file ad hoc with 4 KiB pages. The root builder puts the hashes in the trust
   cache.

837 MB remain. An image outside the list cannot be loaded, so this is for bring-up and is not a complete cache. The limits of the
conversion are in [SOSETTA.md](SOSETTA.md): instructions that these cores lack and that have no conversion stay in the file.
loginwindow with its libraries would add about 890 MB, which this root cannot hold.

### What is stood in for, and what this does not show

- **Root trust.** The manifest is signed with the owner's development key. Apple's own root check still runs and still fails
  (its error is printed); the owner policy then accepts the root.
- **Boot policy and AES** are the placeholders of the section before.
- **Launch constraints** are reported by AMFI and not enforced.
- **Storage.** `/private/var`, `/private/tmp`, `/Library` and `/Volumes` are memory. Nothing persists.
- **Display.** WindowServer drew nothing that can be seen. The panel shows the kernel console.
- **Two of our scripts** stand for `fsck_apfs` and `apfs_boot_util`, as the root has no volume group.
- **Hardware.** Nothing ran on the tablet.

### Commands

`$P` is a private directory. `$CACHE` is the directory of the original cache files, from the SystemOS image of the same
restore archive; `cut` changes them in place, so give it a copy. `$OVERLAY` holds files of the installed system by path
(`route_a_extraction` reads them from the OS image). A program or bundle for `cut` is every one that the root will run.

```sh
T=$R/scripts/route_a_tb371fc_hw_loader O=$R/scripts/route_a_owner_ram_root
# the kernel: --with-launchd as before, and the owner's public key and VerifiedRoot sources
python3 $R/scripts/build_route_a_macos_startup.py ... --with-launchd \
  --owner-ram-root-key $P/owner.vrkey --verified-root $VERIFIED_ROOT --output $P/startup
# the collection: the roots as before, and com.apple.filesystems.tmpfs,
# com.apple.iokit.IOHIDFamily and com.apple.iokit.IOSurface

# the cache
$SOSETTA cache-cut --cache $CACHE --plan $P/plan.json \
  --program $OVERLAY/usr/libexec/configd ... --image /System/Library/PrivateFrameworks/Dyld.framework/Versions/A/Dyld
$SOSETTA cache-translate --cache $CACHE/dyld_shared_cache_arm64e --apply-pauth --leave-unproven-pac \
  --preserve-unsealed-fips --pacga-policy qarma5-svc-v1 --pacga-kernel $PACGA \
  $(python3 -c "import json;[print('--image', i) for i in json.load(open('$P/plan.json'))['images']]") \
  --output-dir $P/converted --report $P/converted.json
$SOSETTA cache-seal --cache $CACHE --translated $P/converted --plan $P/plan.json \
  --output $P/cache --report $P/cache.json

# the root, its signature, and the packed file
python3 $T/make_launchd_root.py --image $DMG --image-sha256 $DMG_SHA256 --overlay $OVERLAY \
  --apfs-tool $APFS --sosetta $SOSETTA --pacga-kernel $PACGA --mib 950 --normal-boot --shell --service-cache \
  --shared-cache $P/cache --shared-cache-report $P/cache.json \
  --apple-job com.apple.notifyd --apple-job com.apple.logd ... --apple-job com.apple.WindowServer \
  --tree /usr/share/icu --tree /System/Library/OpenDirectory --tree /System/Library/Templates/Data/private/var/db/dslocal \
  --tree /System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources --output $P/root
VOLUME=$($APFS $P/root/root.raw volumes | awk 'NR==2{print $2}')
python3 $O/sign_root.py sign --private $OWNER_KEY --image $P/root/root.raw --volume-uuid $VOLUME --output $P/root/root.vroot
python3 $T/pack.py --kernel $KERNEL --ramdisk $P/root/root.raw --owner-manifest $P/root/root.vroot \
  --trust-cache $P/root/TrustCache.bin --placeholder-boot-policy --boot-uuid $VOLUME --qemu-serial \
  --command-line "-v debug=0x14e -noprogress rootdev=md0 launchdsuffix=release ignition_level=0 ignition_force_dylib_root=rootfs" \
  --output $P/boot.img --report $P/boot.json
python3 $T/qemu_check.py --qemu $QEMU --kernel $KERNEL --image $P/boot.img --output $P/run \
  --ram-mib 6144 --clock-mode instruction-1ns --dialogue $P/dialogue.json --seconds 420
```

A boot takes about four minutes to the shell. A service that waits without a message is best found from the stopped
guest: QEMU's gdbserver (attached in the first two runs, with one breakpoint on exceptions; a third run without any debugger gave the same result) reads the kernel's task list, and each thread's saved user registers and frame chain name the
library call it is in. That is how the wait in `gethostuuid` was found.

Next: the project's A650 Metal driver in this root and collection, then a display service, then a visible frame.

## The whole system volume (built 2027-01-01, not started yet)

`make_launchd_root.py` picks single programs for a root of 5 GiB. `make_full_root.py` takes the other way round: Apple's system volume as it is,
with every program converted in place. All of it is private: build it outside the repository and never publish it.

| Step | Input | What it does |
|---|---|---|
| unpack | system volume and OS cryptex of the restore image | `apfs-tool extractall`. Only programs, launchd's files, `usr/share/firmlinks` and `System/Library/Templates/Data` are read later |
| cache | `ipsw extract --dyld`, `sosetta cache-translate`, `sosetta cache-seal` | 4140 of 4142 images. `libcorecrypto_noasm` and `libcorecrypto_trace` are left out: Sosetta refuses their seal. Only `DYLD_IMAGE_SUFFIX` asks for them |
| `code` | the unpacked trees | every arm64 program to `work/code`, with a note per file, so a second call goes on where the first stopped |
| `data` | the volume, `work/code` | `data.tar`, the first contents of the Data volume (`card_data.py pack`) |
| `image` | all of these | the volume unsealed and grown to 24 GiB, converted programs with Apple's owner, mode and flags, own files, jobs, the cache, `TrustCache.bin` |
| sign | `hash_table.py --image root.raw` | the root's hashes behind the image, and a manifest of 1.5 MiB for the kernel (`pack.py --sd-hash-table`) |

Result of 2027-01-01, macOS 27.3: 5298 programs, of which Sosetta refused 40 (`wc`, `ping`, `zip`, `smbd`, `tcpdump` among them: "section leaves
file", or a file type it does not take). These stay as Apple made them, outside the trust cache: expect them not to run. Read back from the finished volume: every 17th converted program, all own
files, and by hand four files of the cache. `apfs-tool verify` finds no error.

What differs from a Mac:

- The boot tasks in `BOOT_TASKS_LEFT_OUT` are not there. launchd restarts the machine when one of them fails, and they are for the Secure
  Enclave, exclaves and EndpointSecurity.
- The cryptex's files are in the volume, and its `System/Library/dyld` is a link to the one cache. What only the cryptex has gets a link on
  the system volume, because dyld does not look into the cryptex here (see [the first starts](ROUTE_A_FULL_ROOT_FIRST_STARTS.md)). 3467 of its files are lost,
  programs among them, and Safari (a cryptex of its own) is missing. The list, the causes and what is open:
  [ROUTE_A_FULL_ROOT_LOSSES.md](ROUTE_A_FULL_ROOT_LOSSES.md).
- DriverKit's shared cache is missing for the same reason, so no driver extension starts.
- Firmlinks are Apple's list without `/AppleInternal` (no such directory in the volume) and `/usr/local` (drivers read firmware there early).

### Where to build it

On a solid-state disk. The same work on a hard disk that also holds the running system made that system wait for more than 30 s for its own
writes, and it lost its disk. On the SSD: unpacking 2 min, programs 4 min, cache 5 min, image 1 min, signing 1 min (16 cores). Run one step at
a time under `systemd-run` with `MemoryHigh=`, and stop when `/proc/pressure/io` of the system disk rises.
