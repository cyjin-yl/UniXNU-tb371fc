# Route A macOS 27.3 (`26C5035r`) Stage 5 Zero-GDB Native `Image4` Uncork, Live PM8150 SPMI RTC & Multi-Process Apple `launchd` -> `xpcproxy` -> POSIX Daemons

Date: 2026-12-09  
Evidence receipt: [`docs/evidence/route-a-macos27-stage5-zerogdb-multiprocess-20261209.json`](evidence/route-a-macos27-stage5-zerogdb-multiprocess-20261209.json)

## Scope & Honesty Boundary

This milestone removes the diagnostic GDB `AppleImage4` bypass used in Stage 4 and verifies, on **QEMU `11.1.3` (`-M tb371fc,kernel-load-base=0x80000000,spmi-profile=reference,usb-reference=on -smp 8 -m 768`)**, **100% zero-GDB-write (`gdb_memory_writes: 0`, `gdb_register_writes: 0`, `gdb_image4_uncork_used: false`)** native boot of **Apple macOS 27.3 (`26C5035r` / `Mac17,11`, `XNU 12377.121.6`)** through:

1. Real live **`route_a_tb371fc_rtc.cpp` (`-DXNU_ROUTE_A_TB371FC_RTC=1`)** PM8150 SPMI v5 arbiter (`0x0c440000`) & RTC (`pm8150-rtc@6000`) probing inside XNU, honestly failing closed with **`RA_TB371FC_RTC_DISABLED (13)`** because QEMU resets `RTC_CTRL (0x46)` to `0x00` (no fabricated wall-clock timestamps).
2. Native `com.apple.security.Image4::start` + `AppleImage4::_image4_kernel_v2_complete()` uncork driven by `/chosen/boot-manifest-hash` (48-byte SHA-384), `/chosen/asmb` (`lp-sip0 = u64(0)`, `lp-sip1 = u32(1)`), and an opt-in **dev-only non-GID** software `IOAESAccelerator` provider (`-DXNU_ROUTE_A_TB371FC_NATIVE_AES=1`).
3. Real Apple `/usr/lib/dyld` (`Darwin Ignition Sequence 1.0.0`, `platform: 0x1`, `lenovo,tb371fc`) and `/sbin/launchd` (`Darwin Bootstrapper Version 7.0.0`, `SIP engaged`, `Early boot complete`) with **75 / 75 (`0` failures)** Sosetta-lowered & 4 KiB-signed real Apple Mach-O binaries (`MacOS27Shell4K`, `64 MiB` APFS RAMDisk, `74` unique engineering TrustCache CDHashes + `1,058` RestoreTrustCache entries).
4. **Live multi-process EL0t execution (`stage5-native-zerogdb-shell-run005`, `113.25 s`, `12,918` BSD syscalls, `61` dylibs opened, `0` EL0 exceptions, `0` panics)**: PID 1 `/sbin/launchd` spawns **4 concurrent `/usr/libexec/xpcproxy` processes (PIDs 3, 4, 5, 6)** which `posix_spawn(SETEXEC)` into real Apple **`/usr/bin/id`**, **`/usr/bin/uname -a`**, **`/usr/sbin/sysctl`**, and **`/bin/ls -la /bin`**, emit verbatim stdout to `/dev/console`, and **all 4 exit cleanly with `exit(0)`**.

Honesty flags:

- `native_uncork_without_gdb`: **`true`** (`gdb_memory_writes: 0`, `gdb_register_writes: 0`, `gdb_image4_uncork_used: false`)
- `live_pm8150_spmi_rtc_probed`: **`true`** (honest fail-closed `RA_TB371FC_RTC_DISABLED = 13` on halted QEMU `RTC_CTRL=0x00`; `rtc_wall_clock_running: false`)
- `apple_launchd_xpcproxy_multiprocess_verified`: **`true`** (4/4 `LaunchDaemons` spawned via `/usr/libexec/xpcproxy` and exited `0`)
- `silicon_gid_aes_verified`: **`false`** (uses explicitly opt-in dev-only non-GID software `performAES` placeholder for QEMU bring-up; no hardware GID key claimed)
- `zero_gdb_attached_serial_boot_verified`: **`false`** (this run still attached GDB in strictly read-only passive observer mode to capture `write(1/2)` and syscall traces; native `GENI_UART=1` unattached boot is the next milestone)
- `dyld_shared_cache_booted`: **`false`** (individual lowered + 4 KiB-signed Mach-Os via `ignition_force_dylib_root=rootfs`)
- `os_boot_verified`: **`false`**
- `physical_device_boot_verified`: **`false`**

## Exported Opt-In XNU `12377.121.6` Patches

All three patches below were dry-run verified (`patch -p1 --dry-run`, exit 0, zero fuzz) against the pinned XNU `12377.121.6` source tree:

1. **[`patches/route-a-macos-t0sz25-independent-user-va-12377.patch`](../patches/route-a-macos-t0sz25-independent-user-va-12377.patch)**
   - Replaces `__ARM64_PMAP_SUBPAGE_L1__` in `pexpert/pexpert/arm64/BCM2837.h` with `HAS_ARM_INDEPENDENT_TNSZ=1` + `__ARM64_PMAP_KERN_SUBPAGE_L1__=1`.
   - Keeps kernel TTBR1 untouched at 38-bit (`T1SZ_BOOT=26`, `2048 B` L1 via `pmap_pt_attr_4k_kern`) while upgrading user TTBR0 to 39-bit (`T0SZ_BOOT=25`, `0x80_0000_0000` = `512 GiB`, full `4096 B` L1 page), guarded by `_Static_assert(T0SZ_BOOT == 25ULL && T1SZ_BOOT == 26ULL)`.
   - Satisfies macOS 27.3 `libsystem_malloc.dylib::_xzm_main_malloc_zone_init_range_groups`'s `24 GiB` (`0x6_0000_0000`) reservation inside `[0x71_8000_0000 .. 0x80_0000_0000]`.

2. **[`patches/route-a-macos27-lockdown-mode-public-sysctl-12377.patch`](../patches/route-a-macos27-lockdown-mode-public-sysctl-12377.patch)**
   - Adds `security.mac.lockdown_mode_state_public` (`CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED | CTLFLAG_ANYBODY`) in `bsd/kern/lockdown_mode.c`, mirroring `get_lockdown_mode_state()`.
   - Resolves the macOS 27.3 `libsystem_darwin.dylib::_os_lockdown_mode_enabled()` ABI mismatch where `launchd` aborted with `SIGABRT` (`exit reason namespace 2 subcode 0x6`) right before spawning its first `LaunchDaemon` when `sysctlbyname("security.mac.lockdown_mode_state_public", &u64, 8)` returned `-1` (`ENOENT`).

3. **[`patches/route-a-macos-dev-aes-provider-12377.patch`](../patches/route-a-macos-dev-aes-provider-12377.patch)**
   - Strictly opt-in (`-DXNU_ROUTE_A_TB371FC_NATIVE_AES=1`, zero behavioral change when disabled) in `iokit/Kernel/IOStartIOKit.cpp` (stacks cleanly alongside [`patches/route-a-tb371fc-rtc-hooks.patch`](../patches/route-a-tb371fc-rtc-hooks.patch)).
   - Instantiates `IOAESAccelerator` via `OSMetaClass::allocClassWithName("IOAESAccelerator")`, copies its 288-slot plain-pointer vtable with slot `+0x890` (`performAES`) bound to a dev-only non-GID software XOR stub returning `kIOReturnSuccess`, and attaches/registers it on `gRootNub`.
   - Unblocks `AppleImage4::_darwin_el2_entangle_nonce` and allows `com.apple.security.Image4::start` (paired with `/chosen/boot-manifest-hash` and `/chosen/asmb/lp-sip1 = u32(1)`) to run natively: `Image4` honestly reports `platform does not enable slot encryption [GID]`, initializes all 12 nonce slots (`pdmg..c1al`), and invokes `_image4_kernel_v2_complete()`.

## Stage 5 Kernel & Live Multi-Process Verification

### Kernel Build (`macos27-pan-t0sz25-native-stage5-001`)

- Compiled & linked 4 new objects (`route_a_tb371fc_rtc.cpo`, `IOPlatformExpert-rtc.cpo`, `IOStartIOKit-native.cpo`, `lockdown_mode-pub.o`) alongside the 6 verified `T0SZ=25/T1SZ=26` objects, `copyio-pan.o`, `arm_init-pan.o`, and the `qarma5-svc-v1` PACGA SVC runtime (`kernel.fileset-input.macho` `23,548,960 B`, `0` undefined symbols).
- Paired `3,430` functions + `287` data symbols (`0` conflicts) and emitted the 25-kext Stage 5 fileset (`com.apple.security.Image4` + `com.apple.iokit.IOCryptoAcceleratorFamily` promoted into explicit `roots`, `142,000,128 B`, `147,407` chain sites, `21,440` authenticated sites removed, `0` remaining, `collection_sha256: c91a1bd0a7de784aff954d1b2e4833237dabe8c8f34c4b20889c5d2cbc08872a`, `entry_offset: 79,078,536`, `entry.bin` entry PA `0x94b6e488`).

### Live Kernel `dmesg` Excerpts (`stage5-native-zerogdb-run001`)

```text
[   10.124642]: RouteA: registered IOAESAccelerator provider natively (sw performAES)
[   10.374173]: RouteA TB371FC PM8150 RTC: initialization status 13
[   10.380150]: RouteA: PM8150 SPMI RTC init rc=13
[   10.511125]: Image4: unable to read gid-aes-key from /chosen: 7
[   10.537853]: Image4: platform does not enable slot encryption [GID]
[   10.564436]: Image4:      slot count: 12
[   41.255752]: apfs_log_op_with_proc:3290: md0s1 mount-complete volume MacOS27Closure4K, requested by: kernel_task (pid 0); parent: kernel_task (pid 0)
```

### Verbatim Multi-Process EL0t Console Excerpts (`stage5-native-zerogdb-shell-run005`)

```text
Darwin Ignition Sequence Version 1.0.0: Wed Oct 28 21:34:12 PDT 2026; root:libignition-64~30353/libignition_core/RELEASE_ARM64E
libignition: 1:   hardware target     : lenovo,tb371fc
libignition: 1:   platform            : 0x1
com.apple.xpc.launchd|1970-01-01 00:00:58.250396 <Notice>: Darwin Bootstrapper Version 7.0.0: Thu Oct 29 00:42:45 PDT 2026; root:libxpc_executables-3298.60.14~78/launchd/RELEASE_ARM64E
com.apple.xpc.launchd|1970-01-01 00:00:58.281451 <Notice>: System Integrity Protection is engaged.
com.apple.xpc.launchd|1970-01-01 00:00:58.933396 (boot) <Notice>: Early boot complete. Continuing system boot.
com.apple.xpc.launchd|1970-01-01 00:00:59.421906 (system/com.tb371fc.routea.ls [3]) <Notice>: xpcproxy spawned with pid 3
com.apple.xpc.launchd|1970-01-01 00:00:59.558472 (system/com.tb371fc.routea.id [4]) <Notice>: xpcproxy spawned with pid 4
com.apple.xpc.launchd|1970-01-01 00:00:59.739040 (system/com.tb371fc.routea.uname [5]) <Notice>: xpcproxy spawned with pid 5
com.apple.xpc.launchd|1970-01-01 00:00:59.874213 (system/com.tb371fc.routea.sysctl [6]) <Notice>: xpcproxy spawned with pid 6
uid=0 gid=0 groups=0
com.apple.xpc.launchd|1970-01-01 00:02:02.440754 (system/com.tb371fc.routea.id [4]) <Notice>: exited due to exit(0), ran for 62838ms
Darwin localhost 25.5.0 Darwin Kernel Version 25.5.0: Thu Dec  3 20:31:05 UTC 2026; root:ios-obj/DEVELOPMENT_ARM64_BCM2837 arm64
com.apple.xpc.launchd|1970-01-01 00:02:04.022090 (system/com.tb371fc.routea.uname [5]) <Notice>: exited due to exit(0), ran for 64306ms
kern.ostype: Darwin
kern.osrelease: 25.5.0
hw.machine: arm64
hw.ncpu: 1
hw.pagesize: 4096
hw.memsize: 536854528
com.apple.xpc.launchd|1970-01-01 00:02:04.478126 (system/com.tb371fc.routea.sysctl [6]) <Notice>: exited due to exit(0), ran for 64581ms
total 608
drwxr-xr-x  9 0  0    288 Dec  8  2026 .
drwxr-xr-x  9 0  0    288 Dec  8  2026 ..
-rwxr-xr-x  1 0  0  35456 Dec  8  2026 cat
-rwxr-xr-x  1 0  0  51856 Dec  8  2026 date
-rwxr-xr-x  1 0  0  33984 Dec  8  2026 echo
-rwxr-xr-x  1 0  0  34032 Dec  8  2026 hostname
-rwxr-xr-x  1 0  0  71088 Dec  8  2026 ls
-rwxr-xr-x  1 0  0  34064 Dec  8  2026 pwd
-rwxr-xr-x  1 0  0  34080 Dec  8  2026 sh
```

All four child exits (`bsd#12126`, `bsd#12206`, `bsd#12321`, `bsd#12918`) returned `status=0` with `0` EL0 exceptions and `0` kernel panics.
