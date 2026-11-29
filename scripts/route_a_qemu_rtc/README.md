# Route A QEMU PL031 UTC backend

This package implements a real UTC clock backend for the existing single CPU QEMU `virt` entry fixture. It reads and writes the PL031 registers, owns an initialized `IOService`, and publishes that object as the `IORTC` resource only after the hardware interface and service lifecycle are ready. The PE UTC wrappers use this backend; the existing PE GMT wrappers already call those UTC wrappers.

This package does not implement the abstract `IORTC` alarm interface. The backend masks and clears the device's alarm interrupt. It does not shorten the existing 30 second IORTC wait, insert a constant time, modify AMFI, or change executable trust decisions.

## Exact integration inputs

The feature must be explicitly enabled with `-DXNU_ROUTE_A_QEMU_RTC=1` when compiling each of these three translation units:

1. The new `source/route_a_qemu_rtc.cpp`.
2. The patched `iokit/Kernel/IOStartIOKit.cpp`.
3. The patched `iokit/Kernel/IOPlatformExpert.cpp`.

The new TU uses IOKit's declared `IOMemoryDescriptor::withPhysicalAddress()` and `map(kIOMapInhibitCache)` interfaces. It explicitly opts into the documented `IOKIT_ENABLE_SHARED_PTR` interface for local ownership. It requires no additional `PEXPERT_KERNEL_PRIVATE` or `MACH_KERNEL_PRIVATE` compilation flag and does not declare private mapping functions itself.

`qemu-rtc-hooks.patch` changes only the two existing files. The public `prepare_hooks.py` requires explicit source and fresh output directories, validates the exact frozen preimages, creates owned overlay copies, and performs forward checking, application to those copies, and reverse checking. The shared prepared sources and their original object files are not modified. `hooks-manifest.json` records the original preparation's preimages, postimages, and patch hash; `evidence/portable-hooks/report.json` records the portable helper's actual checks.

The required synthetic ADT is:

| Path | Property | Exact bytes or encoding |
| --- | --- | --- |
| `/` | `model` | `route-a-qemu-entry-fixture` with one terminating NUL |
| `/arm-io` | `device_type` | `qemu-virt` with one terminating NUL |
| `/arm-io` | `ranges` | Three little endian 64 bit values: child base `0`, parent base `0x08000000`, span `0x04000000` |
| `/arm-io/rtc@1010000` | `compatible` | `arm,pl031\0arm,primecell\0` |
| `/arm-io/rtc@1010000` | `reg` | Two little endian 64 bit values: bus address `0x01010000`, size `0x1000` |

The backend checks subtraction, window containment, and addition overflow before resolving that bus address to physical `0x09010000`. It also checks the exact existing fixture window, so an alternate window producing the same physical address is rejected. Property lengths and trailing NUL bytes are part of the contract.

The original draft used an absolute address in this child `reg` property. The boot owner identified its disagreement with the actual parent `ranges` before any target compile or guest dispatch. `evidence/host01` preserves its 41-group report; `host02` and `host03` preserve the later 48-group reports. They describe earlier source revisions. The final IOKit mapping implementation is tested by `evidence/host04`: 51 groups including descriptor allocation, zero mapping address, short mapping, and reference lifetime assertions for every case. The earlier host results are not target compilation results.

## Hardware and interface contract

The observed boot033 QEMU binary is `/usr/bin/qemu-system-aarch64`, Debian `10.0.13 (1:10.0.13+ds-0+deb13u1)`, SHA-256 `2e7fe3008a900980493a85e606036793fd162153edac0228477579988c53e1f5`. The primary upstream release resolves to commit `98f88efe8f07067667b8d9b1a5ce9551d34036c1`. Source pins, Git blob IDs, and content hashes are in `provenance/qemu-sourcepins.json`.

The [PL031 source](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/rtc/pl031.c) defines the counter, load, identification, and interrupt registers. The [virt board source](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/arm/virt.c) instantiates this device at physical `0x09010000`, with a 4 KiB region and SPI number 2. These source contracts are not a claim that the Debian binary was reproduced from those source bytes.

The physical descriptor covers the exact 4 KiB device window, with read/write direction and an inhibited-cache kernel mapping. A null descriptor, null map, zero virtual address, or wrong map length fails before register access. The eight identification words at offsets `0xfe0` through `0xffc` must be exactly `31 10 14 00 0d f0 05 b1`, including zero upper bits. The control register must read `1`. Only after these checks and the IOService init/attach/start sequence succeed does the backend mask `IMSC`, clear `ICR`, and read the live `DR` counter. Initialization never writes the time load register. Epoch zero is valid and is not treated as absence.

`RouteAQemuRTCGetUTC` reads the current 32 bit counter on every call and zero extends it to `clock_sec_t`. Microseconds are zero because the device has whole second resolution. `RouteAQemuRTCSetUTC` writes `LR`, then checks `DR`; it allows the requested second or the next second, including the counter's natural 32 bit wrap. Out of range seconds and invalid microseconds are rejected without a hardware write. A valid subsecond fraction is quantized to the supported whole second resolution, matching the documented resolution property.

The existing PE setter returns `void`. Therefore the new helper's Boolean is explicitly a routing result: an active backend consumes the call even when the timestamp is rejected. The actual error remains in `route_a_qemu_rtc_last_error` and the kernel log; it is not routed to an unrelated platform setter and is not silently truncated.

## Lifetime and failure observations

Initialization uses a compare/exchange guard. Successful initialization, failed initialization, and a concurrent or reentrant attempt have distinguishable states. Repeated calls do not remap the device or republish the resource. An already published IORTC resource is preserved.

Before publication, every hardware or IOService failure frees its owned service and lets the local owning pointers release the map and descriptor. The map itself retains its descriptor. On success, its owned reference is transferred to `rtc_memory_map` for kernel lifetime before readiness is published. The original IORTC wait remains intact. The backend becomes usable before publication because publishing may immediately wake its calendar consumer.

If publication itself fails after a working backend exists, the package records `RA_RTC_PUBLISH_FAILED`, leaves the missing resource missing, and retains the working mapping/object for kernel lifetime. Existing concurrent UTC readers remain valid, and the original service wait still has its original timeout. This intentionally differs from pre-publication cleanup.

Useful debugger-visible state is:

| Symbol | Meaning |
| --- | --- |
| `route_a_qemu_rtc_state` | 0 unattempted, 1 initializing, 2 fully ready; failure states are enumerated in the TU |
| `route_a_qemu_rtc_last_error` | 0 no error, 1 inactive, 2 argument, 3 seconds outside hardware range, 4 load readback mismatch |
| `route_a_qemu_rtc_mmio` | Actual mapped virtual address after successful hardware/service initialization |
| `route_a_qemu_rtc_initial_seconds` | First actual counter value, including valid zero |
| `route_a_qemu_rtc_publication_count` | Successful resource publications; expected one |

The fixed root model and bus declarations limit the backend to this synthetic fixture. With the compile feature disabled, it defines no symbols. On another platform, on missing/malformed fixture inputs, or when a prior IORTC exists, the PE wrappers retain their original path. Neither the default platform getter nor the underlying class layouts are changed.

## Verification and target build

The host test compiles the production TU with boundary doubles for DeviceTree, IOKit memory ownership, MMIO, and IOService. Its final 51 groups cover the register protocol, parent address translation, malformed identity, lifecycle failure cleanup, publication order, live counter reads, timestamp limits, readback failure, repeated initialization, and publication failure lifetime. The doubles record every MMIO operation, assert both map and descriptor remain alive during register access, and require the real getter to work inside the publication callback. These are host tests, not observations of a running XNU guest.

Reproduction from this package directory, with a user-selected fresh scratch directory outside the source checkout:

```sh
rtc_test_output=/absolute/owned/fresh/rtc-host-tests
mkdir -- "$rtc_test_output"
c++ -std=c++17 -Wall -Wextra -Werror -O2 -Itests tests/test_rtc.cpp -o "$rtc_test_output/test_rtc"
"$rtc_test_output/test_rtc"
python3 prepare_hooks.py --xnu-source /absolute/prepared/xnu --output /absolute/owned/fresh/hooks
python3 compile_target.py --output /absolute/owned/fresh/compile-directory
```

`compile_target.py` preserves the successful target compilation recipe and adds output isolation checks. It uses the pinned native `IORTC.cpo.json` at the recorded `/work/route-a-continue-20261123/kernel-build` location, SHA-256 `00d2c3037d2737d086a19f34199f50d1fc8425beb70e2ad5b69833180f03ed3f`. It changes only the source/output paths and adds the explicit feature define, retaining ordinary ARM64 `-mcpu=generic` flags. It records the source, compiler, command, logs, object, and original object's before/after identity.

Before creating any directory, the driver reads and verifies the pinned recipe and final source, derives the prepared source root from the recipe's `iokit/Kernel/IORTC.cpp` input, and resolves the requested output. It rejects existing outputs, dangling symlinks, and destinations inside the prepared tree, this package or its enclosing Git checkouts, and the baseline recipe/object directories. This includes paths that reach protected inputs through a symlink. Reusing this source with another prepared tree requires that tree's real compile recipe and a new receipt. This driver does not relink a kernel or execute a guest.

The original successful driver is retained as `evidence/target04/compile_target.py`, SHA-256 `19201a86ed0523d94160df834ad9d8180a6f0b6cff09a4fefee0bed982ab080b`. Its source, object, command, and receipt remain unchanged. The output-isolation follow-up was checked with 12 narrow cases under normal Python and Python `-O`; the normal planned command is identical to target04 apart from source and output locations. These checks invoked no target compiler or guest. Their original results are in `evidence/output-guard`, and the portable test can be run without writing bytecode into the package:

```sh
python3 -B tests/test_compile_output_guard.py --package . \
  --recipe /work/route-a-continue-20261123/kernel-build/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IORTC.cpo.json \
  --reference evidence/target04/report.json \
  --report "$rtc_test_output/output-guard.json"
```

Actual target history is preserved without replacing failed results:

| Attempt | Observed result |
| --- | --- |
| `compile001` | Failed: private `ml_io_map_unmappable`/`ml_io_unmap` declarations were not visible; the host shim also used the wrong registration enum name. |
| `compile002` | Failed: the correct enum and mapping declarations compiled, but the full TU platform-expert visibility flag introduced conflicting `printf` declarations from the mixed headers. |
| `compile003` | Failed: the alternative Mach private include domain required a `types.h` that is absent from the original IOKit compile recipe. |
| `compile004` | Passed using the genuine IOKit descriptor/map API and the original IOKit include domain. Return code 0; the original IORTC object was unchanged. |

The final source SHA-256 is `47993b6dfc03847d46f4b23cf8b919cc885cb21153ea14040e88473928ab12e5`. The target object is 179,624 bytes, SHA-256 `bcfa4b13ae2e9b2e079d37f36edc6ce4e21122347c0d2431ec0f7ef7e41e0645`. The exact passing report is `evidence/target04/report.json`, SHA-256 `322a2018da7e47a599ee00b298b6f7258102b982804c950546778738701a5f6c`. It records 107 nonfatal warnings under the existing recipe; diagnostic levels were not reduced. Raw log hashes and relevant diagnostics are retained for all four attempts.

The boot owner independently compiled both hook overlays. Their baseline objects' allocated sections matched the original objects exactly, and prepared sources/old objects were unchanged. The actual summary and original receipt identity are in `evidence/hooks-target/summary.json`.

The XNU boot owner integrates the three resulting objects together with its separately qualified PL011 object, then performs the full link, fresh reference mapping, and actual boot. A passing host protocol or TU compile is not a userspace or RTC runtime success claim.
