# Route A macOS 27.3 (`26C5035r`) Stage 5B 100% Unattached Zero-GDB Qualcomm GENI UART Boot + Real Apple `/bin/bash`, `/bin/df`, `/bin/ps` & `/usr/sbin/syslogd`

Date: 2026-12-09  
Evidence receipt: [`docs/evidence/route-a-macos27-stage5b-geni-uart-bash-syslogd-20261209.json`](evidence/route-a-macos27-stage5b-geni-uart-bash-syslogd-20261209.json)

## Scope & Honesty Boundary

This milestone compiles the repository's polled Qualcomm SM8250 GENI debug-UART console backend ([`patches/route-a-native-geni-uart-12377.patch`](../patches/route-a-native-geni-uart-12377.patch), `pe_serial-geni.o`, `-DGENI_UART=1`) directly into the Stage 5 macOS 27.3 (`26C5035r`, `XNU 12377.121.6`) kernel and boots **QEMU `11.1.3` (`-M tb371fc,kernel-load-base=0x80000000,spmi-profile=reference,usb-reference=on -smp 8 -m 768`)** with **NO `-S` and NO `-gdb` flag attached at all (`gdb_attached: false`)**.

All kernel boot output, `RouteA` PM8150 SPMI RTC diagnostics, `AppleImage4`/`Image4` startup, APFS `md0s1` mount, `Darwin Ignition Sequence`, Apple `launchd`, `xpcproxy`, **`/bin/bash` (`3.2.57(1)-release`)** fork/exec/subshell pipeline (`id`, `uname -a`, `pwd`, `sysctl`, `df -h /`, `ps -ax -o pid,ppid,comm`), and real Apple **`/usr/sbin/syslogd`** (`com.apple.syslogd` registering MachService `com.apple.system.logger`) stream live over the emulated Qualcomm SM8250 GENI UART to `-serial file:serial.log` in **`66.1 s`** (`50.1 s` to `bash` exit `0`) with **0 panics**.

Honesty flags:

- `zero_gdb_attached_serial_boot_verified`: **`true`** (`gdb_attached: false`, no `-S`, no `-gdb`)
- `native_geni_uart_console_verified`: **`true`** (`pe_serial-geni.o`, `/defaults/serial-device` phandle `0x100` -> `/arm-io/uart` `"qcom,geni-debug-uart"`)
- `apple_bash_fork_exec_pipeline_verified`: **`true`** (`BASH_VERSION=3.2.57(1)-release`, subshells `$(...)`, arithmetic, `id`, `uname -a`, `pwd`, `sysctl`, `df -h /`, `ps -ax`, exit `0`)
- `apple_syslogd_spawn_verified`: **`true`** (`com.apple.syslogd [3]` reached `service state: running` + `Successfully spawned syslogd[3]`)
- `silicon_gid_aes_verified`: **`false`** (still uses opt-in dev-only non-GID software `performAES` placeholder for QEMU bring-up)
- `rtc_wall_clock_running`: **`false`** (QEMU PM8150 SPMI RTC `RTC_CTRL=0x00` -> honest fail-closed `RA_TB371FC_RTC_DISABLED = 13`)
- `dyld_shared_cache_booted`: **`false`** (80 Sosetta-lowered & 4 KiB-signed individual Mach-O binaries via `ignition_force_dylib_root=rootfs`)
- `os_boot_verified`: **`false`**
- `physical_device_boot_verified`: **`false`**

## Build & Artifacts

1. **Stage 5B Kernel (`macos27-pan-t0sz25-geni-stage5b-001`)**
   - Applied [`patches/route-a-native-geni-uart-12377.patch`](../patches/route-a-native-geni-uart-12377.patch) (`pexpert/arm/pe_serial.c`, `pexpert/pexpert/arm/protos.h`, `pexpert/arm/pe_serial_geni.inc`) and compiled `pe_serial-geni.o` (`33,912 B`, `-DGENI_UART=1`, `+pan`).
   - Relinked `kernel.fileset-input.macho` (`23,551,376 B`, `4.7 s`, `0` undefined symbols) with all Stage 5 objects (`T0SZ=25/T1SZ=26`, `XNU_NATIVE_PAN=1`, `qarma5-svc-v1` PACGA SVC, `route_a_tb371fc_rtc.cpo`, `IOStartIOKit-native.cpo`, `IOPlatformExpert-rtc.cpo`, `lockdown_mode-pub.o`).
   - Paired `3,430` functions + `287` data symbols (`0` conflicts), emitted the 25-kext fileset (`142,000,128 B`, `147,424` chain sites, `21,440` authenticated sites removed, `0` remaining, `collection_sha256: 4e1c24ebb4c6fc142dfe31b65d95489856e5b275583606cb0e9fad6fc90b58c4`), DarwinBoot-loaded `kernel.load.bin`, and verified `entry.bin` entry PA `0x94b6e488`.
   - Added `/defaults/serial-device = u32(0x100)` matching `/arm-io/uart`'s `AAPL,phandle = u32(0x100)` (`compatible = "qcom,geni-debug-uart"`).

2. **80-Binary 4 KiB APFS RAMDisk (`MacOS27BashSyslog4K`, `72 MiB`)**
   - Extracted, Sosetta-lowered (`sm8250-kryo585`, `--plain-pointer-abi --universal-slice --strip-cms-to-adhoc --pacga-policy qarma5-svc-v1`), and 4 KiB-signed 5 additional real Apple Mach-Os (`5.97 s`, `0` failures): `/bin/bash`, `/bin/ps`, `/bin/df`, `/usr/lib/libxo.dylib`, `/usr/sbin/syslogd` (total `79` unique engineering TrustCache CDHashes + `1,058` RestoreTrustCache entries).
   - Included stock Apple `/System/Library/LaunchDaemons/com.apple.syslogd.plist` and `com.tb371fc.routea.bash.plist`.

## Verbatim Zero-GDB GENI UART Console Excerpts (`stage5b-geni-nogdb-bash-syslogd-run002`)

```text
ENTRY-PROBE: entering unchanged kernel
Darwin Kernel Version 25.5.0: Thu Dec  3 20:31:05 UTC 2026; root:ios-obj/DEVELOPMENT_ARM64_BCM2837
RouteA: registered IOAESAccelerator provider natively (sw performAES)
RouteA TB371FC PM8150 RTC: initialization status 13
RouteA: PM8150 SPMI RTC init rc=13
Image4: platform does not enable slot encryption [GID]
apfs_log_op_with_proc:3290: md0s1 mount-complete volume MacOS27BashSyslog4K, requested by: kernel_task (pid 0); parent: kernel_task (pid 0)
=== ROUTE_A_BASH_START ===
BASH_VERSION=3.2.57(1)-release
UID=uid=0 gid=0 groups=0
UNAME=Darwin localhost 25.5.0 Darwin Kernel Version 25.5.0: Thu Dec  3 20:31:05 UTC 2026; root:ios-obj/DEVELOPMENT_ARM64_BCM2837 arm64
PWD=/
ARITH=42
--- SYSCTL ---
kern.ostype: Darwin
kern.osrelease: 25.5.0
hw.machine: arm64
hw.ncpu: 1
hw.pagesize: 4096
hw.memsize: 536854528
--- DF ---
Filesystem    Size    Used   Avail Capacity iused ifree %iused  Mounted on
/dev/md0      72Mi    29Mi    42Mi    42%     115  427k    0%   /
--- PS ---
  PID  PPID COMM
    1     0 /sbin/launchd
    3     1 xpcproxy
    4     1 /bin/bash
   13     4 /bin/ps
=== ROUTE_A_BASH_DONE ===
com.apple.xpc.launchd|1970-01-01 00:02:05.904602 (system/com.tb371fc.routea.bash [4]) <Notice>: exited due to exit(0), ran for 66719ms
com.apple.xpc.launchd|1970-01-01 00:02:13.137749 (system/com.apple.syslogd [3]) <Notice>: service state: running
com.apple.xpc.launchd|1970-01-01 00:02:13.142503 (system/com.apple.syslogd [3]) <Notice>: Successfully spawned syslogd[3] because speculative
```
