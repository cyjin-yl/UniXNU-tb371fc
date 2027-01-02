# The first starts of the full macOS root on the tablet: pitfalls

State: 2027-01-01, macOS 27.3 (26C5035r), new 256 GB card without Linux. How the root is made:
[ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md](ROUTE_A_BUILD_MACOS_27_3_FROM_IPSW.md) (Chinese), [ROUTE_A_TB371FC_HW_LOADER.md](ROUTE_A_TB371FC_HW_LOADER.md). What it lacks: [ROUTE_A_FULL_ROOT_LOSSES.md](ROUTE_A_FULL_ROOT_LOSSES.md).

Handoff with the next steps: [ROUTE_A_FULL_ROOT_HANDOFF.md](ROUTE_A_FULL_ROOT_HANDOFF.md) (Chinese).

## How far it gets

**Apple's Setup Assistant appears on the tablet (2027-01-01, kernel `v77`, root `out5`).** The owner saw its first page, the Language Chooser. Before it:
root and Data mount, the services start, Wi-Fi joins without help, `WindowServer` draws with NativeMetal (263 frames in two minutes). `fskitd` runs, now
that LiveFS is in the collection. The owner chose a language by touch; it is stored (`AppleLanguages` = `zh-Hans`). **Then the chooser comes back:**
`SetupAssistantSpringboard` ends after one second with "Failed to create SetupUserSession", and `loginwindow` begins again. The cause: `mbsystemadministration` puts the temporary
home folder into a RAM disk image, and the kernel has no `com.apple.driver.AppleDiskImages2` ("Cannot find IO object of class AppleDiskImagesController").

The Language Chooser's animation is slow: "Failed to allocate MTLTexture for 2944x1840 RGhA IOSurface", and `nextDrawable` returns nil. Its threads
wait for GPU memory (boot-arg `tb371fc-gpu-pool=256`). Whether a larger pool is enough has not been tried.

`watchdogd`, `IOMFB_bics_daemon` and `apsd` (no `ProductType`, also with the model `TB371FC1,1`) still crash, `mobileactivationd` does not start
(`posix_spawn`: Operation not permitted). DriverKit's converted cache and programs are in this root but driver extensions are switched off (`dk=0x1001`).

## The pitfalls, in the order met

| What was seen | Cause | What to do |
|---|---|---|
| panic `IOFindBSDRoot: selected block root initialization failed, errno 22` | The card was partitioned with `sfdisk`, which writes 2048 as the first usable sector of the GPT. The kernel's reader took only 34. The partitions themselves were right | `first-lba: 34` in the `sfdisk` script. `sdcc2_gpt.c` takes 34 to 2048 now |
| the same panic with errno 60, log `start failed at CMD0: 60`, four tries | The SD controller did not start; no command was sent. Seen in two starts that came directly from the boot menu, which had used the card. **Cause not proven.** The menu's own Linux has trouble with this card, see the next line, so the card's state may be left over from it | Start again, or switch off and on. `sdcc2.c` resets the whole controller first now, as Linux does. Run on the tablet once after the menu: the card started at the first try |
| the menu's Linux (6.12) hangs while it writes to the card: `mmc0: tuning execution failed: -5`, I/O errors. **A file then has the right hash until the cache is dropped, and a wrong one afterwards** | The card runs at 202 MHz (SDR104) there. At 50 MHz the same write went through at once and was right. It is an early build; whether a later kernel does better with this card has not been tried | In the menu's shell: `echo 50000000 > /sys/kernel/debug/mmc0/clock` before writing. Check a written file only after `sync` and `echo 3 > /proc/sys/vm/drop_caches` |
| panic `init_featureflags[21] exited`, SIGABRT | `launchd` marks some programs so that their crash stops the system. Why it aborts is open | boot-arg `panic_on_crash_disabled=1`. It hides nothing: the crash is still in the log |
| the tablet restarts about 50 s after the kernel's start, without a panic | **Our mistake:** the image had no `first-light-run=`. Without it nothing feeds the watchdog | `first-light-run=3600` for a test, `first-light-run=forever` for a system that is used (new; the first run with it was up for four minutes when this was written). A kernel that stands still is reset in all cases |
| the console is silent and takes no input, as if the system had stopped | The USB console had stalled, several times and after much output. The system went on running. Why it stalls is open | Switch the host's USB port off and on: `echo 1` and then `echo 0` to `…/9-2-port2/disable` under `/sys/bus/usb/devices`. Do this **before** calling it a hang |
| typed commands reach the tablet's shell with letters missing, or with `AT` in front | Two readers on one line: a `head` left from a broken transfer on the tablet, and ModemManager on the PC, which sends `AT` to every new serial port | `killall head` on the tablet; begin each command with Ctrl-U and a new line |
| `loginwindow` ends at once: `Library not loaded: /usr/lib/libLaunchServicesSupport.dylib … not in dyld cache`. **It went on after the lost file was back in the cryptex** | The library lives in the OS cryptex. dyld looks there only if `libignition` hands it the cryptex. At `ignition_level=0` every stage that could do so is skipped ("ignition level insufficient"), and the higher levels want a Preboot volume and grafts, which this root has not. `ignition_force_dylib_root=cryptex` alone changes nothing: tried | Links from the system volume into the cryptex, as Apple's own root has them for WebKit and others. 38 were missing. `make_full_root.py` makes them now (`cryptex_links`) |
| `watchdogd` ends at once with SIGTRAP, again and again | It finds no watchdog service in the kernel and stops on purpose (read from its code: `connect_to_kext() unexpectedly failed`). Harmless here | open: a service on the SoC's watchdog |
| `init_featureflags` aborts at the start of the system | Cause open. Started by hand in the running system it ended with 0 | `panic_on_crash_disabled=1`, as above |
| a file sent over the USB console arrives broken right after the tablet came up | ModemManager's `AT` went into the middle of it | Compare the SHA-256 on the tablet before the file is used, and send it again |
| every file of the cryptex belonged to user 1000 | Unpacked as a normal user and copied back with those owners | `chown -R 0:0` on the cryptex. `make_full_root.py` had it right (`-O 0:0`); the repair by hand had not |
| the boot menu does not start an image named in `bootmenu.once` | Not looked into. The name of an entry (`macos`) works | Change `bootimg` in `entries/macos.conf` and write `macos` to `bootmenu.once` |
| `WindowServer` waits for `clocksyncd` without an end, no `IOTimeSync` service in the registry | Only a kext named as a root of the collection keeps its personalities. As a mere dependency it is there and never starts | Name `IOTimeSyncFamily`, `IOgPTPPlugin` and `IONetworkingFamily` as roots (`scripts/route_a_native_network.py`) |
| `IOTimeSyncClockManager` is there but never registers | It wants an `IOEthernetInterface` with a BSD name. Our cards were attached to the network stack only | `package/Tb371fcInput/EthernetPort.cpp` |
| `ifconfig -l` shows only `lo0`; `configd` logs "waiting for quiet"; `IOUserResources` stays busy | A driver extension of Apple's wants `com.apple.driver.driverkit.serial`. The kernel waits for a missing kext and does not give up (watched for 4 minutes). `dk=0x1001` (no start of driver extensions) did not help | The kext as a root |
| `WindowServer`: "No suitable Metal devices present after 30 seconds", then abort. `metal_check` can open the kernel service and gets no device | Our bundle in `/System/Library/Extensions` lacked the `restricted` flag, which the small root sets. Metal loads a bundle only from a place the Sandbox protects. **Confirmed on the tablet:** with the flag the same kernel service is used and frames are drawn | `protected_own()` in `make_full_root.py` |
| `apsd` ends with "object cannot be nil (key: ProductType)", and Setup Assistant stands still after the language (its main thread waits in `ApplePushService`) | `apsd` asks for `ProductTypeDescForAnalytics`, not `ProductType`. MobileGestalt reads that from `sub-product-type` of the device tree's `/product` node, which we did not have. The model's own name (the first idea) was not it | `sub-product-type`, `unique-model` and `product-description` in `route_a_tb371fc_boot.py`, names of our own. **Confirmed with `v81`:** `apsd` stays up, and Setup Assistant goes through its pages to the account |
| the signed root is larger than the file on the card | `hash_table.py` puts its table behind the volume. A root copied from a signed one already has one | `truncate -s 24G` before signing again |
| Language Chooser runs, the screen shows the pointer and no window | Its main thread waits for StorageKit, `storagekitd` for FSKit, and `fskitd` ends with "sending mach port to kernel: -536870911": no `com.apple.filesystems.lifs` in the kernel | `com.apple.filesystems.lifs` as a root of the collection (also `autofs` and `hfs.kext`). **Confirmed:** the window appears |
| `/dev/ttyACM0` on the PC is a plain file, and the tablet's console is silent | Our script wrote with `tee` while the tablet was away, so `tee` made the file, and the kernel could not make the device | Check `-c /dev/ttyACM0` before writing. Repair: delete the file, `mknod -m 660 /dev/ttyACM0 c 166 0` |
| A language is chosen and the Language Chooser comes back | `SetupAssistantSpringboard`: "Failed to create SetupUserSession", because the RAM disk image for its home folder cannot be attached (error 153) | `com.apple.driver.AppleDiskImages2` as a root of the collection. **Confirmed with `v78`:** the home folder and the setup user are made |
| A language is chosen, a login window flashes, the tablet restarts ("SessionAssistantSpringboard_MiniBuddy_ERROR") | The automatic login of `_mbsetupuser` ends with "pam_start failed: 4": "no pam_krb5.so found". `/usr/lib/pam/*.so.2` has no execute permission, and the list of files to convert had been chosen by that permission | Choose code by its first bytes, never by its mode. A look at the other 51,605 files of the root found exactly these 17 modules. **Confirmed with `out7`:** `su root -c id` works, `_mbsetupuser` is logged in |
| After a language is chosen the screen stays black, no restart (`v79` + `out7`) | Setup Assistant logs "SIPD check - bad security state!" and waits behind its own black window for an answer to a repair alert. It had asked for the key store of the Secure Enclave, whose node does not exist here | `package/Tb371fcKeyStore`: the node exists and says that this machine has no such protection. **`v80`: the check is passed** and Setup Assistant goes on to its pages (log) |
| Widgets, `UIKitSystem`, `avatarsd`, `homeenergyd`, the speech synthesizers end at once: "Assertion failed: (cachePatch->overrideOffsetOfImpl == DylibPatch::endOfPatchTable)" | All are Mac Catalyst programs (platform 6). There dyld replaces macOS images by their `/System/iOSSupport` twins with the cache's patch table, and Sosetta's `cache-seal` had cleared it (110 MB of zeros) | `cache-seal --keep-patch-table` ([patch](../patches/route-a-sosetta-keep-patch-table.patch)). The table is now equal to Apple's, page by page. **Confirmed with `out9`:** `UIKitSystem` and Weather run |
| The account is made, then "switching" stands still, and the login window does not take the password | The password was never stored: "Failed to create first SEP credential", and Open Directory then drops the whole change. The account has no `ShadowHash` data | `no_sep_credential.py`: no account is eligible for a credential in the Secure Enclave, so the module's own branch without one is used. **Not started yet** |
| `PerfPowerServices` uses about one core after login on v83 | The owner found no `AppleSMC` service in IOKit. One hypothesis is that a client retries enumeration until it receives `0xb8` (past the end). | PR #318 supplies the telemetry table. PR #319 loads the original family first and registers a `Tb371fcAppleSMC` subclass, avoiding the duplicate metaclass that blocked `IOUSBHostFamily` in QEMU. [Check the binding and enumeration counters](#checking-perfpowerservices-after-login). |
| Setup Assistant stands still on the Apple Account page, also after "Set Up Later" | An Apple Account needs a key in the Secure Enclave and Apple's certificate for the device, and there are none here. Why the page does not go on after "Set Up Later" is not known | Skip the page with Apple's managed setting `SkipCloudSetup`. **After it the user logged in again and reached the desktop.** Put the file there directly: `defaults write` refuses that folder |
| On the desktop: "XProtect is damaged" | `XProtect.app` is on the Data volume (`/Library/Apple`). After conversion it has our ad-hoc signature, and `syspolicyd` refuses it ("Gatekeeper rejection"). Programs of the sealed root are not asked | Open. Turning Gatekeeper off is no answer. Plan: [keep the original file and translate its pages as they are read](ROUTE_A_SOSETTA_TRANSPARENT.md) |

## Checking PerfPowerServices after login

The kernel build needs `Tb371fcSmc.cpp`, `Tb371fcAppleSmc.cpp` and the
`AppleSMC.generated.h` for the matching kernelcache. `tb371fc-applesmc=1`
requests the binding and starts the five-second sampler. `tb371fc-thermal=1`
alone starts the standalone telemetry service. The MM8013 gauge uses
`tb371fc-battery=1`.

On a build containing the counters, record these read-only observations while
the symptom is present. Compare the same PID over ten seconds.

```sh
ioreg -r -c AppleSMC -d 1 | head -n 1
ioreg -r -c Tb371fcAppleSMC -d 1 | head -n 1
ioreg -r -c Tb371fcSmcService -d 1 | head -n 1
kmutil showloaded | grep -E 'com\.apple\.(driver\.AppleSMC|iokit\.IOUSBHostFamily)([[:space:]]|$)'
for sample in 1 2 3; do
    date -u
    ps -axo pid,pcpu,time,comm | awk '$NF ~ /(^|\/)PerfPowerServices$/ {print $1, $2, $3}'
    sysctl kern.tb_smc_enum kern.tb_thermal
    if [ "$sample" -lt 3 ]; then sleep 5; fi
done
```

In `kern.tb_smc_enum`, `binding=off` means the binding has yet to be
requested. `waiting` covers thread startup and waiting for the platform.
`registering` covers up to 120 attempts to load the family and register
the subclass. `thread_failed`, `registration_failed` and `publish_failed`
identify the failed step. `submitted` means `registerService()` returned.
Check IOKit for the actual service and the counters for subsequent calls.

The counters are per-boot totals for all clients of the AppleSMC binding.
Each field is sampled independently. The standalone service has its own
user client and contributes zero to these counters.

| Counter | What to look for between samples |
|---|---|
| `ypc`, `ypc_rejected` | Calls through `smcHandleYPCEvent` and the subset rejected for invalid arguments or insufficient output space. |
| `ypc_bad_cmd` | Exchanges answered with the unsupported-command result `0x82`. |
| `ypc_index_ok`, `ypc_end` | Successful key-at-index replies and past-end replies through the user client. |
| `direct_index_ok`, `direct_end` | The same results through the direct `smcGetKeyFromIndex` method. |

If CPU time keeps rising, check whether the binding is published and whether
the exchange counts move. A rising `ypc_end` proves the driver returned
`0xb8`. Repeated scans by a client can still consume CPU. Attribution to
`PerfPowerServices` requires a process sample. Older builds can lack this
sysctl. `kern.tb_thermal` becomes available after the first poll.

The table starts with `#KEY`, the board revision marker and `FNum=0`. Valid
TSENS readings add up to three temperatures. A successful gauge read adds
four battery keys. A confirmed PM8150B input path adds `BATP` and `AC-W`.
`gauge_valid` and `charger_known` in `kern.tb_thermal` distinguish unavailable
readings from measured values. A failed gauge poll withdraws the prior sample
on the next SMC refresh. The available charge status cannot establish charge
inhibition, so querying `CH0I` returns `0x84` (unknown key).

Host tests cover both 80-byte and 168-byte exchanges, including complete
walks of the initial and 12-key tables, short reads, and sensor loss and
recovery.

On 2027-01-02 the physical tablet booted `owner-smc-01` with the updated
Wi-Fi root and entered the desktop unattended. IOKit showed both TB
services. `kmutil` listed AppleSMC 3.1.9 and IOUSBHostFamily 1.2.
The sampler reported 12 keys, valid gauge data and known input status.
The binding reported `submitted`, 12 indexed YPC reads, one past-end reply
and zero rejected, unsupported or direct index operations. Total YPC calls
rose from 79 to 146 during observation.

On `owner-01` with the same root, `PerfPowerServices` repeatedly read
92–100% CPU. On `owner-smc-01` its running process used 0.11 CPU seconds
in the first 25 seconds sampled. Over the full 307 seconds it consumed
6.44 CPU seconds (3.42 to 9.86, 2.10% of one core on average), including
a brief 114.2% reading. Extending that same sample to 2,116 seconds
gave 18.07 CPU seconds (3.42 to 21.49, 0.854% of one core). The system
service was already running. The YPC counters combine all clients, so
the identity of the enumerator remains open.

```sh
python3 tests/test_route_a_tb371fc_smc.py -v
python3 tests/test_route_a_battery_telemetry.py -v
```

## What to do differently

1. **Read a new card with the kernel's own code before handing it over.** `sdcc2_gpt.c` compiles on a PC. Run on the card's two tables it showed the
   first fault in a minute. `sfdisk --verify` and the hashes had all passed.
2. **Compare the boot-args of a new image with those of the last image that worked.** The missing watchdog argument cost two starts, and looked like
   a fault of the SD card.
3. **Change the kernel without taking the card out.** In the menu's diagnostic shell, send the 38 MB image over the USB console (2 s), compare its
   SHA-256 there, point the entry to it and restart.
4. **Write only what changed.** The repaired root is 24 GiB, and 183 MiB of it differed. Compare old and new image in 64 KiB blocks, send the blocks
   over the USB console, write them in place (`dd conv=notrunc`, so the file keeps its place on the card), then drop the cache, read the same blocks
   back and compare their SHA-256. 40 s in all, and the card stays in the tablet.
5. **When a library is "not loaded", ask two questions:** is the file there, and does dyld look there? The first repair answered only the first, and cost a start.
