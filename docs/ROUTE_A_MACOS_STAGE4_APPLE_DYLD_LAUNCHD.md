# Route A macOS 27.3 (`26C5035r`) Stage 4 Real Apple `dyld` + 59/59 Dylib Closure + `/sbin/launchd` Live EL0 Bootstrap

Date: 2026-12-08  
Evidence receipt: [`docs/evidence/route-a-macos27-stage4-apple-dyld-launchd-20261208.json`](evidence/route-a-macos27-stage4-apple-dyld-launchd-20261208.json)

## Scope & Honesty Boundary

This milestone verifies, on **QEMU `11.1.3` (`-M tb371fc,kernel-load-base=0x80000000 -smp 8 -m 768`)**, the Sosetta plain-pointer ABI translation, 4 KiB CodeDirectory re-signing, and live EL0t execution of real **Apple macOS 27.3 (`26C5035r` / `Mac17,11`, `XNU 12377.121.6`)** `/usr/lib/dyld` (`Darwin Ignition Sequence 1.0.0`), **all 59 / 59** transitive `launchd` system dylibs, and **`/sbin/launchd` (`Darwin Bootstrapper Version 7.0.0`)** through complete early boot (`Early boot complete. Continuing system boot.`), bootstrap mode entry/exit, and steady-state `kevent_id` event-loop idle with **0 EL0 exceptions, 0 exits, and 0 kernel panics** (`2,419` BSD syscalls observed over `161.31 s`):

- `apple_dyld_ignition_verified`: **`true`**
- `apple_launchd_closure_59_of_59_loaded`: **`true`**
- `apple_launchd_bootstrap_event_loop_verified`: **`true`**
- `native_uncork_without_gdb`: **`false`** (this run used a two-point diagnostic GDB uncork of `AppleImage4::_kmod_expert_finalize` and `__ZL6__cork + 0x10`; native zero-GDB uncork requires instantiating `IOAESAccelerator` and supplying `/chosen/boot-manifest-hash` for `com.apple.security.Image4::start`)
- `dyld_shared_cache_booted`: **`false`** (loaded individual lowered + 4 KiB-signed dylibs via `ignition_force_dylib_root=rootfs`, not a converted full macOS `dyld_shared_cache`)
- `child_daemon_spawn_verified`: **`false`** (minimal 48 MiB RAMDisk omitted `LaunchDaemons/*.plist` and task-access server)
- `os_boot_verified`: **`false`**
- `physical_device_boot_verified`: **`false`**

## Code Changes Included

1. **Standalone `sosetta-core` Proof Completeness ([`cyjin-yl/sosetta`](https://github.com/cyjin-yl/sosetta/tree/v0.3.0/crates/sosetta-core/src))**
   - `image.rs` / `cache_audit.rs`: expose Mach-O `section_64.reserved2` (stub stride) on code sections.
   - `roots.rs`: add `image_stub_entries()` striding `S_SYMBOL_STUBS` (`flags & 0xff == 8`) by `reserved2` (resolves unreferenced `libsystem_platform.dylib` stub 0 `braaz x16`).
   - `proof.rs`: pass `(Grade::Stub, stubs)` in `prove()` and add `literal_pool_words()` excluding non-code, non-function-start words proven read by `LDR literal` or `ADR + LD1` (resolves `libsystem_m.dylib` inline 4-double Taylor table at `0xa510..0xa52f` whose low word of `1/8!` decodes as `ldrab`).
   - Added unit tests `standalone_stubs_and_literals_tests::{image_stub_entries_strides_symbol_stubs, literal_pool_marks_adr_ld1_and_ldr_literal_but_skips_starts}` (`cargo test`: `125 passed; 0 failed; 1 ignored`).
   - Combined with existing `--pacga-policy qarma5-svc-v1 --pacga-kernel <MH_EXECUTE>` (handling `libobjc.A.dylib` and `libsystem_trace.dylib`), `sosetta translate` lowered **59 / 59 (`0` failures)** real macOS 27.3 `launchd` closure Mach-Os for `sm8250-kryo585` plain-pointer ABI.

2. **Reusable 4 KiB Mach-O CodeDirectory Re-Signer & v1 TrustCache Builder**
   - `scripts/route_a_macos_resign_4k.py` + `tests/test_route_a_macos_resign_4k.py` (`4/4` unit tests passing).
   - Re-hashes thin 64-bit Mach-O `CS_CodeDirectory` blobs (`>= 0x20400`, SHA-256) from Apple Silicon `pageSize=14` (16 KiB) to `pageSize=12` (4 KiB), updating `__LINKEDIT` and `LC_CODE_SIGNATURE` before hashing page 0 while preserving all non-CodeDirectory SuperBlob slots (Requirements `0x2`, Entitlements XML `0x5`, Entitlements DER `0x7`, Launch Constraints `0x9`, etc.).
   - Builds sorted, deduplicated v1 TrustCache images and XNU ADT multi-cache bundles.

## Three Real Kernel / Userspace Blockers Diagnosed & Resolved

1. **Code Signature Page Shift (`14` vs `12`)**
   - Kernel `msgbuf` (`_msgbufp`) reported `disallowing unsupported code signature page shift: 14` (`EBADEXEC = 85`) inside `cs_validate_csblob()`.
   - Re-signing all 60 binaries (`/usr/lib/dyld` + 59 closure files, total `28,436,800 B` = `27.12 MiB`) to `pageSize=12` and registering their 60 sorted CDHashes in a v1 TrustCache (`24,672 B`, paired with `1,058` RestoreTrustCache entries) passed `cs_validate_csblob`, **AMFI**, **ASP**, and **Sandbox** (`_load_machfile=0`, `_load_dylinker=0`, `_exec_mach_imgact=0`, `_load_init_program=0`).

2. **`AppleImage4` Userspace Cork Blocking `libignition`**
   - `sysctl("security.mac.img4.ignition_blob")` waited inside `AppleImage4::__darwin_trap_ignition_get_blob` on `_kmod_expert_get_userspace_cork`.
   - `AppleImage4::_kmod_expert_finalize` calls `IOService::waitForMatchingService("IOAESAccelerator", -1)` and polls `ldaprb [__ZL6__cork + 0x10]` (set to `1` by `_image4_kernel_v2_complete`, called from `com.apple.security.Image4::start`).
   - Temporarily uncorked via GDB in this milestone (`[3.80s]`); next milestone removes the GDB bypass natively by registering `IOAESAccelerator` (present in Stage 4's `IOCryptoAcceleratorFamily`) and providing a 48-byte `/chosen/boot-manifest-hash` for `Image4::start`.

3. **39-Bit (`T0SZ=25`, 512 GiB) Independent User VA for `libsystem_malloc` (`xzone_malloc`)**
   - Under `BCM2837.h`'s original `__ARM64_PMAP_SUBPAGE_L1__` (`T0SZ=26`, 256 GiB user VA), `libsystem_malloc.dylib::_xzm_main_malloc_zone_init_range_groups` reserves a `24 GiB` (`0x6_0000_0000`) range inside `[0x71_8000_0000 .. 0x80_0000_0000]` (`454..512 GiB`), causing either `pmap_enter_options_internal: attempt to map illegal VA 0x0000007b76000000` or (when clamped via `arm64_maxoffset=0x4000000000`) `brk #1`: `BUG IN LIBMALLOC: pointer range initial reservation failed`.
   - Enabled `HAS_ARM_INDEPENDENT_TNSZ=1` + `__ARM64_PMAP_KERN_SUBPAGE_L1__=1` (keeping **`T1SZ_BOOT=26`**, 38-bit kernel TTBR1 unchanged via `pmap_pt_attr_4k_kern`, while upgrading user TTBR0 to **`T0SZ_BOOT=25`**, 39-bit = `0x80_0000_0000` = `512 GiB`, full `4096 B` 512-entry L1 page via `pmap_root_alloc_size`, `_Static_assert(T0SZ_BOOT == 25ULL && T1SZ_BOOT == 26ULL)`), recompiling 6 objects (`pmap`, `arm_vm_init`, `sleh`, `start`, `locore`, `sysctl`) while preserving `XNU_NATIVE_PAN=1` and the QARMA5 PACGA SVC runtime.
   - Relinked `kernel.fileset-input.macho` (`23,527,296 B`, verified `_arm64_pmap_max_offset_default == 0x8000000000`), paired `3,430` functions + `287` data symbols (`0` conflicts), emitted the 25-kext Stage 4 fileset (`141,983,744 B`, `147,399` chain sites, `21,440` authenticated sites removed, `0` remaining), and DarwinBoot-loaded `kernel.load.bin`.

## Key Verbatim Live EL0t Console Excerpts (`stage4-t0sz25-closure-run001`)

```text
Darwin Ignition Sequence Version 1.0.0: Wed Oct 28 21:34:12 PDT 2026; root:libignition-64~30353/libignition_core/RELEASE_ARM64E
libignition: 1:   hardware target     : lenovo,tb371fc
libignition: 1:   rd                  : md0
libignition: 1:   initproc            : 0x1
libignition: 1:   platform            : 0x1
libignition: 1:        hello: commence primary ignition
libignition: 1:        hello: hello from launchd.1
libignition: 1:      goodbye: ignition sequence complete
com.apple.xpc.launchd|1970-01-01 00:00:57.636506 <Notice>: hello, launchd UUID: 96360FC3-2FDE-3EEE-A403-7DFCA7B44AC3
com.apple.xpc.launchd|1970-01-01 00:00:58.249980 <Notice>: Darwin Bootstrapper Version 7.0.0: Thu Oct 29 00:42:45 PDT 2026; root:libxpc_executables-3298.60.14~78/launchd/RELEASE_ARM64E
com.apple.xpc.launchd|1970-01-01 00:00:58.269934 <Notice>: Restore environment starting.
com.apple.xpc.launchd|1970-01-01 00:00:58.270804 <Notice>: System Integrity Protection is engaged.
com.apple.xpc.launchd|1970-01-01 00:00:58.803831 <Notice>: launchd logging initialized. name: com.apple.xpc.launchd pid: 1
com.apple.xpc.launchd|1970-01-01 00:00:58.957846 (boot) <Notice>: Early boot complete. Continuing system boot.
com.apple.xpc.launchd|1970-01-01 00:00:58.959925 (system) <Notice>: entering bootstrap mode
com.apple.xpc.launchd|1970-01-01 00:00:59.015512 (system) <Notice>: exiting bootstrap mode
com.apple.xpc.launchd|1970-01-01 00:00:59.015789 (system) <Notice>: exiting ondemand mode
com.apple.xpc.launchd|1970-01-01 00:00:59.123429 <Notice>: Flushed 28 logs [limit: 20]
```

After completing bootstrap at `29.36 s` wall time (`bsd#2226`), `launchd` stayed alive in its `kevent_id(375)` dispatch loop (`bsd#2237..2419`, firing every ~5.4 s) until the `160 s` observation deadline (`161.31 s` total) with `0` exceptions, `0` exits, and `0` panics.
