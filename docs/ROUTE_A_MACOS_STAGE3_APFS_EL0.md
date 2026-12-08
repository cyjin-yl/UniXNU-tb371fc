# Route A macOS 27.3 (`26C5035r`) Stage 3 APFS Root Mount & Owned `PLATFORM_MACOS` EL0 PID 1

Date: 2026-12-08  
Evidence receipt: [`docs/evidence/route-a-macos27-stage3-apfs-el0-20261208.json`](evidence/route-a-macos27-stage3-apfs-el0-20261208.json)

## Scope & Honesty Boundary

This milestone verifies, on **QEMU `11.1.3` (`-M tb371fc,kernel-load-base=0x80000000 -smp 8`)**, the complete real **macOS 27.3 (`26C5035r` / `Mac17,11`, `XNU 12377.121.6`)** Stage 3 kernel + storage + APFS + owned `PLATFORM_MACOS` PID 1 EL0 handoff:

- `os_boot_verified`: **`false`**
- `apple_userspace_verified`: **`false`** (this run boots an owned ordinary ARM64 static `PLATFORM_MACOS` PID 1 probe, not Apple's dynamic `/sbin/launchd` + `/usr/lib/dyld` + macOS `dyld_shared_cache`)
- `physical_device_boot_verified`: **`false`**

## Verified Build & Live QEMU Execution Chain

1. **PAN-Enabled Native macOS 27.3 Kernel Relink**
   - Recompiled only `copyio.o` (`sha256: 6a540979...`) and `arm_init.o` (`sha256: 6063c9ea...`) with `-D XNU_NATIVE_PAN=1 -Xclang -target-feature -Xclang +pan` against the frozen macOS 27.3 prepared XNU tree (`ac9718fb1af618d5ce8678d0dc6e8a58f252216f`).
   - Relinked `kernel.fileset-input.macho` (`23,510,344 B`, `sha256: 437aad38...`) with `-Wl,-kernel -Wl,-add_split_seg_info -Wl,-fixup_chains`.
2. **Stage 3 20-Kext Ordinary-Pointer Fileset Emission & DarwinBoot Load**
   - Paired `3,430` functions and `287` data symbols against `kernelcache.release.mac17j.raw` (`0` conflicts, `0` missing symbols inside the 20-kext closure).
   - Converted `19,601` authenticated pointer sites to `0` remaining (`output_authenticated_sites: 0`) across `AppleImage4`, `AppleMobileFileIntegrity` (`--early-amfi`), `corecrypto`, `CoreTrust`, `pthread`, `IOStorageFamily`, `apfs`, `AppleEffaceableStorage`, and `AppleFSCompression*`, re-sealed all FIPS HMACs, and loaded with the production DarwinBoot C copy loop (`kernel.load.bin`, `141,983,744 B`).
3. **Real Kernel Blockers Diagnosed & Resolved Live**
   - **`_IOKitInitializeTime` (`waitForService("IORTC")`)**: Observed 30-second virtual timeout cleanly under `-icount shift=5`; motivates linking `scripts/route_a_tb371fc_rtc/` for 0 ms PM8150 SPMI v5 RTC init.
   - **`_sdt_init -> _ml_unsafe_kernel_text+0x28` (`BRK #0xbffc`)**: Resolved cleanly by supplying `/chosen/kernel-ctrr-to-be-enabled = u32(0)` in the TB371FC ADT.
   - **`_load_init_program_at_path -> _copyout` PAN Fault Loop**: Resolved cleanly by the `XNU_NATIVE_PAN=1 +pan` `copyio.o`/`arm_init.o` relink above.
   - **Negative Platform Enforcement Control (`EXEC_EXIT_REASON_WRONG_PLATFORM = 14`)**: Booting an owned `PLATFORM_IOS` static PID 1 triggered `_process_signature` -> `OS_REASON_EXEC (9)` / `EXEC_EXIT_REASON_WRONG_PLATFORM (14 = 0xe)`, confirming live `XNU_TARGET_OS_OSX` platform enforcement.
4. **Live Stage 3 APFS Mountroot & Owned `PLATFORM_MACOS` PID 1 EL0 Syscalls (`12.038s` / `13.224s`)**
   - `PthreadRegistrationObserver`: `_pthread_kext_register` -> 26-slot plain-pointer table ABI (`25/26` populated, `0` authenticated) -> `_bsd_init` persistence -> `_pthread_init` -> `com.apple.kec.pthread::pthread_init` (`0xfffffff008b45554`) -> clean return -> `_bsd_init.return` (`breakpoints_removed: true`).
   - `com.apple.filesystems.apfs`: `_apfs_module_start` -> `_vfs_fsadd` -> `_vfs_mountroot` -> `_apfs_vfsop_mountroot` -> `_apfs_vfsop_mount` -> returned `0`; `_vfs_mountroot` returned `0`.
   - `UserspaceHandoffObserver`: `_vfs_mountroot` (`0`) -> `_thread_bootstrap_return` -> `_load_init_program` -> `_exec_mach_imgact` (`0`) -> `_load_machfile` (`0`) -> first real EL0t (`cpsr=0x0`) syscall `open("/dev/console")` (`x16=5`, `pc=0x100c0c02c`), followed by `getpid()` (`1`), `write(0, "ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001\n")`, `select(5s)`, and post-sleep `getpid()` (`1`).

## Observer Fixes Validated by Live Execution

Running `scripts/route_a_macos_userspace_handoff.py` live against QEMU revealed three real-world edge cases fixed in this change and covered by `tests/test_route_a_macos_userspace_handoff.py`:

- Unwrap `entry.bounded_memory_read` dictionary responses (in addition to raw `bytes` test doubles) and allow fixed-size (`<= 512 B`) stack-resident `arm_saved_state64` reads outside the static kernel image `[vbase, vend]`.
- Skip early kernel EL1 synchronous exceptions at `_sleh_synchronous` (`73` observed before EL0 entry) and re-arm the breakpoint instead of disarming EL0 exception capture.
- Accept real XNU `12377.121.6` `_thread_bootstrap_return` ordering (entered after `_vfs_mountroot` succeeds to dispatch `_bsdinit_task` via AST) and add `breakpoint_kind="Z1"` hardware breakpoint support.
