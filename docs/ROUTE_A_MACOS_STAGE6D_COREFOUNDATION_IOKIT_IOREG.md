# Route A macOS 27.3 (`26C5035r`) Stage 6D — 109 Translated Real Apple Frameworks (`CoreFoundation`/`IOKit`/`Foundation`/`Security`/`IOSurface`/`IOMobileFramebuffer`) & Live `/usr/sbin/ioreg` + `/bin/launchctl` + `/sbin/dmesg`

## Summary

Stage 6D expands our live zero-GDB, zero-RAMDisk macOS 27.3 (`26C5035r`, XNU `12377.121.6`) VerifiedRoot UFS LUN0 image (`/dev/disk1s1`) from minimal BSD/libSystem userspace to **189 real Apple macOS 27.3 Mach-O binaries & frameworks** (`109` newly translated & 4K re-signed frameworks and administrative CLI tools, `223.5 MiB` arm64 4K, **`0` missing strong `LC_LOAD_DYLIB`/`LC_REEXPORT_DYLIB`/`LC_LOAD_UPWARD_DYLIB` dependencies**, `188` unique engineering CDHashes in TrustCache + `/sbin/launchd` + Apple restore TrustCache):

1. **109/109 Real Apple macOS 27.3 Frameworks & Tools Translated to Plain-Pointer SM8250 4K (`sosetta-next` + `route_a_macos_resign_4k.py`)**:
   - Extracted loose Mach-Os from the unencrypted macOS 27.3 (`26C5035r`) image, translated all `arm64e` PAC/pointer-auth code to SM8250 Cortex-A77 plain-pointer ABI (`--target sm8250-kryo585 --plain-pointer-abi --pacga-policy qarma5-svc-v1`), and re-signed with 4 KiB (`page_shift=12`) CodeDirectories.
   - Resolved dual SHA-1 + SHA-256 CodeDirectory normalization on `/usr/lib/libxar.1.dylib` (`325` instruction edits, `0` retained PAC sites, `native_on_target: true`, `161,344 B`) to achieve **0 missing strong dylibs** across all 189 binaries.
   - Major real Apple frameworks now loaded and running natively on 4K pages:
     - `CoreFoundation.framework`, `IOKit.framework`, `Foundation.framework`, `Security.framework`, `IOSurface.framework`, `IOMobileFramebuffer.framework`, `CoreServices.framework`, `Network.framework`, `CFNetwork.framework`, `Accelerate.framework`, `APFS.framework`, `libxar.1.dylib`, plus Swift runtime dylibs (`libswiftCore`, `libswiftDarwin`, `libswiftDispatch`, `libswiftFoundation`, `libswiftObjectiveC`, `libswiftXPC`, etc.).
   - Major real Apple administrative CLI tools now executing live under `launchd`:
     - `/usr/sbin/ioreg`
     - `/bin/launchctl`
     - `/sbin/dmesg`
     - `/usr/sbin/nvram` (staged)
     - `/usr/sbin/sysctl`, `/bin/bash`, `/bin/df`, `/usr/bin/uname`, `/usr/sbin/syslogd`
2. **Live Apple `/usr/sbin/ioreg` Inspects 48 Live IORegistry Nodes on `lenovo,tb371fc`**:
   - Running `/usr/sbin/ioreg -p IOService -d 3` and `/usr/sbin/ioreg -n "RouteA TB371FC SM8250 Board Hardware" -l` over real Apple `CoreFoundation` + `IOKit.framework` + `Security.framework` traversed and printed **48 live IORegistry nodes**, confirming:
     - Root `OS Build Version = "26C5035r"`, `OSKernelCPUType = 16777228` (`ARM64`), `OSKernelCPUSubtype = 0` (plain-pointer `arm64`).
     - `lenovo,tb371fc` (`IOPlatformExpertDevice`) -> `options` (`IODTNVRAM`), `IOAESAccelerator`, `ArmDTPlatform` -> `IOPMrootDomain`, `ArmCpu`, `AppleImage4`, `Image4`, `RouteATb371fcUfsBlock` -> `IOBlockStorageDriver` -> `IOMedia` -> `AppleAPFSContainerScheme` -> `AppleAPFSMedia` -> `AppleAPFSContainer` -> `MacOS27Stage6DFW4K@1` (`AppleAPFSVolume`) -> `AppleAPFSVolumeBSDClient`.
     - `IOResources` -> **`RouteA TB371FC SM8250 Board Hardware`** (`GCCClocksEnabledMask = 511`, `I2CBusesOnlineMask = 511`, `I2CSlavesPresentMask = 8191`, `FramebufferWidth = 2944`, `FramebufferHeight = 1840`, `MM8013VoltageMV = 4144`, `MM8013SocPercent = 80`), **`IODisplayWrangler`** (`com.apple.iokit.IOGraphicsFamily`), **`AppleUSBHostResources`** (`com.apple.iokit.IOUSBHostFamily`), **`IOHIDResource`** & **`IOHIDSystem`** (`com.apple.iokit.IOHIDFamily`), **`IOSurfaceRoot`** (`com.apple.iokit.IOSurface`), **`AppleMobileFileIntegrity`**, **`AppleSystemPolicy`**, and **`com_apple_filesystems_apfs`**.
3. **Live Apple `/bin/launchctl list`, `/sbin/dmesg`, `/usr/sbin/sysctl hw.tb371fc`, `/bin/df -h /`**:
   - `/bin/launchctl list` reported live LaunchDaemons cleanly:
     - `3  0  com.apple.syslogd`
     - `4  0  com.tb371fc.routea.bash`
   - `/sbin/dmesg` dumped XNU's live kernel ring buffer cleanly.
   - `/usr/sbin/sysctl hw.tb371fc` reported all 40 live board hardware telemetry keys (`gcc_clocks_mask: 511`, `i2c_buses_online_mask: 511`, `i2c_slaves_present_mask: 8191`, `fb_width: 2944`, `fb_height: 1840`, `fb_depth: 32`, `fb_nonzero_samples: 11667`, `apple_subsystems_mask: 79`, `apple_services_active_mask: 7`).
   - `/bin/df -h /` confirmed the 320 MiB RSA-3072 VerifiedRoot APFS root (`/dev/disk1s1 320Mi 253Mi 65Mi 80% /`).
   - Adding stock XNU boot-arg `sched_preemption_disable_debug_mode=0` prevented QEMU single-vCPU TCG I/O latency from triggering XNU's 6.250 ms DEVELOPMENT preemption-disable hygiene watchdog (`osfmk/arm/preemption_disable.c`).

## Live Boot Receipt (`stage6d-ioreg-launchctl-frameworks-run002`)

- Elapsed: **`212.53 s`** (`stop_reason: stage6d_ioreg_launchctl_frameworks_complete`, **`0` panics**, **`0` crashes**, `gdb_attached: false`, `ramdisk_used: false`, `ufs_lun0_used: true`).
- GENI UART serial output: **`195,361 B`**, SHA-256 `7944f960acb9f2c62e10984c65dc69adf5ce227f83f05e64c584b3260f757964`.
- VerifiedRoot UFS LUN0 APFS image (`apple-macos27-stage6d-fw-4k.apfs`): `335,544,320 B` (`81,920` 4K blocks), SHA-256 `42bd32107d702300249c1347a1af96a879eec7547acb44e590976cff249c79ca`, Volume 0 UUID `9F5DDD70-145D-4276-B7F7-ED76F43FE582`, RSA-3072 signed `manifest.bin` `2,621,984 B` (SHA-256 `0fb29d6609ab01efe292b5bf5f7e0518b0a422f509a4b66b4c459ad64f3b81ea`), `TrustCache-stage6d-frameworks-4k.bin` `27,488 B` (SHA-256 `78a4a82b4c1d6714a7e30f8ae3e2cf16e2efe45da6075a6802731409d8d56ad1`, `188` unique engineering CDHashes).
- Note on `run001` -> `run002` debugging: `run001` initially stopped at `dyld: Library not loaded: /usr/lib/libxar.1.dylib` (from `Security.framework`) and triggered XNU's 6.250 ms TCG preemption-disable timeout; promoting `libxar.1.dylib`'s existing SHA-256 alternate CodeDirectory to primary, translating via `sosetta-next`, re-signing 4K, and passing `sched_preemption_disable_debug_mode=0` resolved both cleanly on `run002`.

## Honest Non-Claims

- Stage 6D loads **loose translated Mach-O frameworks** from rootfs (`ignition_force_dylib_root=rootfs`), not yet the full `dyld_shared_cache` (`dyld_shared_cache_booted: false`).
- All QEMU I2C companions remain explicit synthetic digital reference fixtures in `cyjin-yl/qemu-tb371fc`, not physical hardware readings.
- `PE_Video` framebuffer (`fb_nonzero_samples: 11667`) is XNU's linear `vc-text=1` console, not yet WindowServer/Quartz/Adreno 650 GPU scanout.
- `silicon_gid_aes_verified`, `rtc_wall_clock_running`, `dyld_shared_cache_booted`, `os_boot_verified`, and `physical_device_boot_verified` remain `false`.
