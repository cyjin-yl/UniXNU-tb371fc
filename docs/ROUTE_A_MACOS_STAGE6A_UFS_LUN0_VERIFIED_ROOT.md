# Route A macOS 27.3 (`26C5035r`) Stage 6A Zero-GDB, Zero-RAMDisk Qualcomm SM8250 UFS LUN0 Verified APFS Root (`/dev/disk1s1`)

Date: 2026-12-09  
Evidence receipt: [`docs/evidence/route-a-macos27-stage6a-ufs-lun0-verified-root-20261209.json`](evidence/route-a-macos27-stage6a-ufs-lun0-verified-root-20261209.json)

## Scope & Honesty Boundary

This milestone eliminates the in-memory `RAMDisk` completely (`ramdisk_used: false`, `ufs_lun0_used: true`) and boots real **Apple macOS 27.3 (`26C5035r` / `Mac17,11`, `XNU 12377.121.6`)** directly off emulated **Qualcomm SM8250 UFS LUN0 (`/dev/disk0` -> APFS `/dev/disk1s1`)** on **QEMU `11.1.3` (`-M tb371fc,kernel-load-base=0x80000000,spmi-profile=reference,usb-reference=on,ufs-embedded-ref-clock=on -smp 8 -m 768`)** with **NO `-S` and NO `-gdb` attached (`gdb_attached: false`)**, streaming all output natively over the Qualcomm SM8250 GENI UART in **`48.57 s`** with **0 panics**.

The full live boot path traverses:
1. Cold Qualcomm SM8250 UFS Host Controller + SMMU (`0x15000000`, streams `0xe0`/`0x4e0`) + SCSI LUN0 DMA (`TB371FC UFS: LUN 0 ready, block=4096 count=18432 DMA=996c1000; read-only BSD root`).
2. Real `RouteATb371fcUfsBlock` (`IOBlockStorageDevice`, verified **329-slot** macOS 27.3 `TARGET_OS_OSX=1` vtable, `sizeof(IOBlockStorageDevice) == 0x90`, **41 / 41** `com.apple.iokit.IOStorageFamily` imports bound with **326 / 326** provider vtable slots verified and **0** unresolved cells) publishing real Apple `IOMedia` + `IOMediaBSDClient` (`BSD root: disk0, major 1, minor 0`).
3. Real **`VerifiedRoot` RSA-3072-PKCS1v1.5-SHA256** + per-4 KiB-block SHA-256 verification (`OwnerRootManifest` `590,368 B` firmware boot payload authenticating all `18,432` blocks of `MacOS27BashSyslog4K`, UUID `5CD1555B-A220-45AD-B220-EF2D4E99CCD1`; independent dev owner policy preserving Apple's `FSIOC_KERNEL_ROOTAUTH` check).
4. Real Apple **`com.apple.filesystems.apfs`** mounting **`/dev/disk1s1`** (`MacOS27BashSyslog4K`) as `/` (`df -h /` prints `/dev/disk1s1 72Mi 29Mi 42Mi 42% /`).
5. Real Apple `/usr/lib/dyld` (`rd : ufs0`) -> `/sbin/launchd` -> `/usr/libexec/xpcproxy` -> **`/bin/bash` (`3.2.57(1)-release`)** running `id`, `uname -a`, `pwd`, `sysctl`, `df -h /`, `ps -ax` (`exit(0)`) AND real Apple **`/usr/sbin/syslogd`** (`com.apple.syslogd [3]` reaching `service state: running`).

Honesty flags:

- `zero_ramdisk_ufs_lun0_macos27_verified`: **`true`** (`ramdisk_used: false`, `ufs_lun0_used: true`, `/dev/disk1s1` mounted as `/`)
- `macos27_iostorage_329_slot_abi_verified`: **`true`** (`sizeof == 0x90`, 41 bindings, 326 vtable slots verified, 0 unresolved)
- `verified_root_rsa3072_owner_policy_verified`: **`true`** (`18,432` 4 KiB blocks verified, independent dev owner policy — not an Apple seal/ticket)
- `zero_gdb_attached_serial_boot_verified`: **`true`** (`gdb_attached: false`)
- `silicon_gid_aes_verified`: **`false`** (opt-in dev-only non-GID software `performAES` placeholder for QEMU bring-up)
- `rtc_wall_clock_running`: **`false`** (`RA_TB371FC_RTC_DISABLED = 13` on halted QEMU `RTC_CTRL=0x00`)
- `dyld_shared_cache_booted`: **`false`** (80 lowered & 4 KiB-signed individual Mach-Os via `ignition_force_dylib_root=rootfs`; Stage 6A removes the RAMDisk capacity ceiling that previously prevented multi-GiB UFS roots with full `dyld_shared_cache`)
- `os_boot_verified`: **`false`**
- `physical_device_boot_verified`: **`false`**

## Code Changes Included

1. **`scripts/route_a_native_provider_imports.py` + `tests/test_route_a_native_provider_imports.py`**:
   - Registers the reviewed **macOS 27.3 (`26C5035r`) `com.apple.iokit.IOStorageFamily`** 41-symbol / 329-slot provider-imports contract (`0878cdcbc73b1b6a69df7c5ac29e739268b9e734d9bc69cc5caa968c6b8b5533` bound to `kernelcache.release.mac17j.raw` SHA-256 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`) alongside the existing iPadOS `24A446` contract (`14775fed...`).
2. **`patches/route-a-macos27-ufs-iostorage-abi-12377.patch`**:
   - Opt-in (`-DXNU_ROUTE_A_MACOS_IOSTORAGE_ABI=1`) guard allowing `route_a_tb371fc_ufs_iokit.cpp` to compile against the macOS 27.3 `TARGET_OS_OSX=1` 329-slot `IOBlockStorageDevice` header without modifying the pinned `24A446` source file.

## Verbatim Zero-GDB GENI UART Excerpts (`stage6a-ufs-geni-nogdb-run001`, `48.57 s`)

```text
RouteA: registered IOAESAccelerator provider natively (sw performAES)
RouteA TB371FC PM8150 RTC: initialization status 13
RouteA: PM8150 SPMI RTC init rc=13
TB371FC UFS: LUN 0 ready, block=4096 count=18432 DMA=996c1000; read-only BSD root
dev_init:296: disk0 device accelerated crypto: 0 (compiled @ Oct 30 2026 01:13:02)
dev_init:299: disk0 device_handle block size 4096 block count 18432 features 0 internal
nx_mount:1181: disk0 initializing cache w/hash_size 1024 and cache size 4096
nx_mount:1506: disk0 checkpoint search: largest xid 15, best xid 15 @ 5
nx_mount:1533: disk0 stable checkpoint indices: desc 4 data 56
BSD root: disk0, major 1, minor 0 (read-only UFS LUN0)
apfs_log_op_with_proc:3290: disk1s1 mount-complete volume MacOS27BashSyslog4K, requested by: kernel_task (pid 0); parent: kernel_task (pid 0)
libignition: 1:   rd                  : ufs0
=== ROUTE_A_BASH_START ===
BASH_VERSION=3.2.57(1)-release
Filesystem      Size    Used   Avail Capacity iused ifree %iused  Mounted on
/dev/disk1s1    72Mi    29Mi    42Mi    42%     115  427k    0%   /
  PID  PPID COMM
    1     0 /sbin/launchd
    3     1 xpcproxy
    4     1 /bin/bash
   13     4 /bin/ps
=== ROUTE_A_BASH_DONE ===
com.apple.xpc.launchd|1970-01-01 00:02:14.908689 (system/com.tb371fc.routea.bash [4]) <Notice>: exited due to exit(0), ran for 67478ms
com.apple.xpc.launchd|1970-01-01 00:02:22.130664 (system/com.apple.syslogd [3]) <Notice>: Successfully spawned syslogd[3] because speculative
```
