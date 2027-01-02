# Route A Shim Inventory, Compliance Boundaries & Part 1–5 Replacement Roadmap (macOS 27.3 on TB371FC)

**Date:** 2027-01-02  
**Target Hardware:** Lenovo TB371FC / Qualcomm Snapdragon 870 (SM8250) / Adreno 650 / PM8150 + PM8150B + PM8150L  
**Target OS:** macOS 27.3 (`26C5035r`, Route A plain-ARM64 ABI, XNU `12377.121.6` + Darwin 26 adaptations)  
**Baseline Commit:** `25ea340` (after PR #310)  
**Companion Docs:** [Stand-ins & missing parts](ROUTE_A_STAND_INS.md), [Full-root handoff](ROUTE_A_FULL_ROOT_HANDOFF.md), [First-start pitfalls](ROUTE_A_FULL_ROOT_FIRST_STARTS.md), [Peripherals plan](ROUTE_A_MACOS_PERIPHERALS_PLAN.md), [NPU & App Store boundaries](ROUTE_A_NPU_AND_APP_STORE.md)

This document is **Part 1 (read-only audit & architecture roadmap)** of a five-part effort to replace temporary userspace shims, binary patches, and kernel stubs with clean in-kernel IOKit drivers, direct Qualcomm SM8250 hardware forwarding, or truthful local software implementations. It records no new kernel build, QEMU, or physical tablet verification; every follow-up Part lands as independent, separately verified PRs.

---

## Non-Negotiable Security & Compliance Boundaries

Every PR in Parts 1–5 strictly upholds these rules:

1. **No forged Apple hardware identity:** Never forge, copy, or spoof Apple Secure Enclave (SEP) identity, factory BAA attestation certificates, DeviceIdentity keys, or ECID pairing material.
2. **No DRM, anti-fraud, or code-signing bypass:** Never reverse-engineer, reconstruct, or bypass FairPlay, `FairPlayIOKit`, ADI, Anisette, ABSinthe, App Store anti-fraud/receipts, AMFI, code signing, entitlements, Seatbelt sandbox profiles, SIP (`lp-sip0 = 0`), or Gatekeeper (`syspolicyd`).
3. **Truthful external compatibility boundaries:** Where Apple server-side services reject non-Apple hardware attestation (Apple Account / iCloud / App Store), fix only **standard public** OS plumbing (networking, UTC clock/NTP, TLS, public Root CA trust store, public OS APIs), document the exact server-side attestation block honestly, and stop without attempting circumvention.

### Red-Line Risk Tiers

- **L0 (Green — No red-line exposure):** Direct Qualcomm SM8250 hardware forwarding or standard POSIX/BSD/IOKit driver plumbing with zero Apple identity or DRM surface.
- **L1 (Yellow — Must stay explicitly non-Apple / non-SEP):** Local OS security or platform abstractions (software keystore, local account auth policy, software AES, persistent NVRAM, transparent runtime translation preserving original Apple signatures). Must declare non-Apple/non-SEP status truthfully and never weaken signing, sandbox, or Gatekeeper checks.
- **L2 (Red — External hardware/DRM boundary, strictly out of scope):** Requires Apple factory SEP identity, BAA certificates, FairPlay DRM, Apple factory calibration data (FDR/BICS), or Exclave hardware. Must stay fail-closed and documented honestly.

---

## 1. Complete Inventory of Existing Shims, Binary Patches & Stubs

### 1.1 Userspace Stand-In Daemons & Temporary Bridges

| ID | Exact File(s) | Current Behavior | Target Form | Tier | Follow-Up Part / PR |
|---|---|---|---|---|---|
| **U1** | `scripts/route_a_absent_service/unixnu_absentd.c` (`/usr/libexec/unixnu-absentd`, via `deny-exec` + `exec-stand-in`) | Claims `com.apple.mobileactivationd` under `launchd` and immediately cancels every peer XPC connection so clients do not hang forever; fabricates no activation data. | **Explicit compatibility boundary** (keep honest fail-closed refusal; never forge activation). | **L2** | **Part 5** (document block; do not replace with forged activation) |
| **U2** | `scripts/route_a_absent_service/unixnu_absentd.c` | Same immediate XPC cancel for `cryptexd` (`com.apple.security.cryptexd`, `com.apple.security.cryptex.xpc`). | **Standard OS volume layout:** real Preboot volume + APFS cryptex grafts allowing real `cryptexd` to run. | **L1** | **Part 4 / PR-4B** (retire `cryptexd` from `deny-exec` & `unixnu_absentd.c`) |
| **U3** | `package/MacRelay/` (`tablet-relay.sh`, `wifi-join.c`, `mcp-relay`) | Reads plaintext SSID/password from `/private/var/db/tablet-relay` and writes `sysctl debug.tb371fc_wifi_join`. | **SM8250/QCA6390 in-kernel IOKit driver:** native `AirPortDriver` (`package/QcaWifi/Airport.c` + `EthernetPort.cpp`) with System Settings Wi-Fi UI. | **L0** | **Part 4 / PR-4A** |
| **U4** | `scripts/route_a_guest_lab/network.plist` | Static SystemConfiguration plist hardcoding `en0` as Ethernet (`USB` + DHCP). | **Standard OS service:** dynamic `configd` Wi-Fi service created for `AirPortDriver`. | **L0** | **Part 4 / PR-4A** |
| **U5** | `package/MacSensors/` (`Hub.c`, `main.c`, `serve.sh`, `hexagonrpcd`) + `package/Tb371fcInput/CoverSysctl.c` | Userspace QRTR/QMI/protobuf daemon reads SLPI hall sensor and writes `sysctl kern.tb_cover` (toggles backlight only). | **SM8250 SLPI forwarding + IOKit driver:** keep SLPI firmware server (`hexagonrpcd`), wire IOKit clamshell/ALS/IMU properties into display/sleep lifecycle. | **L0** | **Part 2 / PR-2E** |
| **U6** | `package/MacSound/TabletSound.c` + `package/QcomDsp/{SoundHost,MicrophoneHost}.cpp` | CoreAudio HAL plugin over `/dev/tb371fc-sound` char device; 1 ms polling periods; tablet observed 32 B vs 20 B APR header mismatch. | **SM8250 ADSP/WCD938x forwarding + native driver:** fix 32 B APR header, convert to interrupt-driven DMA, migrate toward `IOAudio2Family` / `AudioDriverKit`. | **L0** | **Part 2 / PR-2E** |

### 1.2 Binary Patches, Root Volume Omissions & Manual Overrides

| ID | Exact File(s) / Setting | Current Behavior | Target Form | Tier | Follow-Up Part / PR |
|---|---|---|---|---|---|
| **B1** | `scripts/route_a_tb371fc_hw_loader/no_sep_credential.py` | Binary-patches `/System/Library/OpenDirectory/Modules/PlistFile.bundle/Contents/MacOS/PlistFile` (`__plistfile_attrs_is_eligible_for_sepCredential` -> `mov w0, #0; ret`) and renews CodeDirectory hashes (breaks Apple CMS signature) so accounts save salted `ShadowHash` passwords without SEP. | **Clean local OS auth plumbing:** drive OpenDirectory onto its non-SEP `ShadowHash` path via truthful non-SEP `AppleKeyStore` capability response or clean local directory policy (`;DisabledTags;SecureToken`), retiring binary patching. | **L1** | **Part 3 / PR-3B** |
| **B2** | `scripts/route_a_tb371fc_hw_loader/make_full_root.py` `BOOT_TASKS_LEFT_OUT` | Deletes 7 boot tasks (`init_data_protection`, `init_exclavekit`, `endpointsecurityd`, `mobile_obliterator`, `darwinos-boot-task`, `sysstatuscheck`, `mantashutdownhelper`) so `launchd` does not reboot on failure. | Enable `EndpointSecurity.kext` to restore `endpointsecurityd` (**in-kernel**); evaluate local data-protection plumbing; keep Exclave/SEP-hardware tasks truthfully omitted (**L2**). | **L1/L2** | **Part 4 / PR-4C** (`endpointsecurityd`); Exclave/SEP stay **L2** |
| **B3** | `scripts/route_a_tb371fc_hw_loader/make_full_root.py` `cryptex_links()` | Creates 38+ symlinks from System volume into `/System/Volumes/Preboot/Cryptexes/OS`. | **Standard OS volume layout:** genuine Preboot volume & APFS cryptex grafts. | **L1** | **Part 4 / PR-4B** |
| **B4** | `/Library/Managed Preferences/com.apple.SetupAssistant.managed.plist` | Apple MDM managed preferences (`SkipCloudSetup`, `SkipSetupItems=AppleID`) skipping Apple Account screen after `akd` fails without SEP/DeviceIdentity. | **Explicit compatibility boundary** (keep standard MDM skip; separately investigate why "Set Up Later" stalled in Setup Assistant UI). | **L2** | **Part 5** |
| **B5** | On-tablet `launchctl disable system/com.apple.PerfPowerServices` | Manually disables `PerfPowerServices` to stop 100% single-core CPU spin when SMC key enumeration lacks `kPastTheEnd (0xb8)`. | **SM8250 hardware forwarding + IOKit SMC service:** real TSENS/MM8013-backed SMC key table with clean `0xb8` termination; re-enable `PerfPowerServices`. | **L0** | **Part 2 / PR-2A + PR-2B** |
| **B6** | Boot-arg `dk=0x1001` | Disables DriverKit extensions (converted 66/66 cache + 22/22 extensions already staged in `out5` via `patches/route-a-sosetta-driverkit-fips.patch`). | **Standard OS driver framework:** validate on tablet, fold into `make_full_root.py`, remove `dk=0x1001`. | **L1** | **Part 4 / PR-4C** |
| **B7** | Boot-arg `panic_on_crash_disabled=1` | Prevents kernel panic when early boot jobs (e.g., `init_featureflags`) abort. | **Standard OS service fix:** diagnose `init_featureflags` early abort and remove boot-arg. | **L0** | **Part 4 / PR-4C** |
| **B8** | Offline re-signing (`XProtect.app` Gatekeeper rejection on Data volume) + non-enforcing Launch Constraints + 41 Sosetta-refused binaries (`ping`, `wc`, `nc`, `smbd`, `netbiosd`, `zip`, `unzip`, `tcpdump`, etc.) | Offline translation breaks original Apple CMS signatures on Data volume; 41 tools fail Sosetta lowering. | **Pure software (Sosetta transparent runtime translation):** preserve unmodified files and original Apple signatures on disk (`docs/ROUTE_A_SOSETTA_TRANSPARENT.md`); extend Sosetta for missing Mach-O/instruction forms. Never disable Gatekeeper or AMFI. | **L1** | **Part 4 / PR-4D** |

### 1.3 In-Kernel Stubs, Refusal Nodes & Placeholders

| ID | Exact File(s) | Current Behavior | Target Form | Tier | Follow-Up Part / PR |
|---|---|---|---|---|---|
| **K1** | `package/Tb371fcKeyStore/NoKeyStore.cpp` (`tb371fc-no-keystore=1`) | Publishes `Tb371fcNoKeyStore` named `"AppleKeyStore"` + `AppleKeyStoreUserClient`; accepts `kOpen (0)`, answers `aks_fv_sidp_status` (`0x54/0x1a`) with `kIOReturnUnsupportedMode`, refuses & logs all other selectors (first 96). | **Pure software local keystore (explicitly non-SEP):** use tablet `TB KEYSTORE` logs to implement local software keybag via XNU `corecrypto` while keeping SEP-exclusive hardware ops (SIDP, BAA, DeviceIdentity, Touch ID) fail-closed. | **L1** | **Part 3 / PR-3A** |
| **K2** | `patches/route-a-macos-dev-aes-provider-board-hw-12377.patch` (superseding `route-a-macos-dev-aes-provider-12377.patch`) | Hooks `IOAESAccelerator` vtable `+0x890` (`performAES`) with ephemeral per-boot software AES-256-CBC (replaced XOR stub after `v79`) so `AppleImage4` does not panic at boot. | **Pure software / audited hardware crypto:** retain truthful software AES-256-CBC (never claiming Apple UID/GID keys); separately audit EL1 XPU accessibility of SM8250 QCE (`0x01dd0000`) / UFS ICE (`0x01d88000`) read-only before any MMIO access. | **L1** | **Part 2 / PR-2D** |
| **K3** | `package/Tb371fcSmc/NoSmc.cpp` (added `53fe39b`, **reverted `d57828d`**) | Attempted empty `AppleSMC` / `AppleSMCClient` returning `#KEY=0`; reverted because `OSMetaClass("AppleSMC")` collided with linked `com.apple.driver.AppleSMC`, breaking `IOUSBHostFamily`. | **SM8250 hardware forwarding + collision-free IOKit driver:** (1) `Tb371fcSmcService` + pure C11 SM8250 TSENS v2 (`0x0c263000`/`0x0c265000`) & MM8013 key engine; (2) `LateMetaClass` subclass of `AppleSMC` (same pattern as `EthernetPort.cpp`/`MacHidInput.cpp`). | **L0** | **Part 2 / PR-2A + PR-2B** |
| **K4** | `scripts/route_a_tb371fc_hw_loader/pack.py` `PLACEHOLDER_MANIFEST_HASH` | Injects fixed `SHA-384("route-a: no boot manifest")` as `/chosen/boot-manifest-hash`. | **Pure software (owner verified boot):** real owner-signed `VerifiedRoot` (`VROOT01`) SHA-384 boot digest (explicitly non-Apple). | **L1** | **Part 3 / PR-3C** |
| **K5** | `scripts/route_a_tb371fc_nvram.py` `empty_nvram_proxy()` | Injects an empty, volatile 8 KiB CHRP v1 NVRAM bank on every boot; changes do not persist. | **Pure software + persistent storage (`IONVRAMController`):** validated CHRP v1 read/write serializer backed by dedicated GPT partition or synced Data-volume file (no forged Apple security variables). | **L0** | **Part 2 / PR-2C** |
| **K6** | `package/Tb371fcInput/Clock.cpp` (`tb371fc-clock=1`) | Polling thread (600 iterations / 60 s) overriding calendar time from PM8150 RTC + static boot-args `tb371fc-clock-offset`/`tb371fc-clock-min` because full-root kernel does not publish `IORTC`. | **SM8250/PM8150 hardware forwarding (`IORTC`):** unify into `scripts/route_a_tb371fc_rtc/` with read-only PMIC counter + NVRAM-persisted epoch offset; retire 60 s polling thread. | **L0** | **Part 2 / PR-2C** |
| **K7** | `scripts/route_a_first_light/boot_progress.c` (`first-light-run=forever`) | Feeds SM8250 APSS WDT (`0x17c10000`) from timer IRQ; no IOKit watchdog service exists, so `watchdogd` crashes with `SIGTRAP`. | **SM8250 hardware forwarding + IOKit driver:** hand off `0x17c10000` to `Tb371fcWatchdog` IOKit service after `bsd_init` so `watchdogd` attaches cleanly while preserving hard reset on kernel hang. | **L0** | **Part 2 / PR-2D** |
| **K8** | `package/Tb371fcInput/Battery.cpp` sleep-prevention assertion | Permanently holds `kIOPMDriverAssertionPreventSystemIdleSleepBit \| kIOPMDriverAssertionPreventDisplaySleepBit`. | **SM8250 PSCI 1.1 + PDC (`0x0b220000`) suspend/wake:** implement sleep/wake hooks across drivers and remove permanent assertion. | **L0** | **Part 2 / PR-2E** |
| **K9** | `package/PlatformPower/Tb371fcPlatformPower.cpp` | Isolated pre-MAC `ApplePMGR` subclass whose CPU core/cluster/idle slots panic (`unavailable()`) and AON slots return `0xffffffff`. | **SM8250 hardware forwarding:** keep unsupported Apple AON slots fail-closed; actual CPU/power domains live in `CpuFrequency.cpp` (EPSS), `SecondaryCpu.cpp` (PSCI), and `Rpmh.c`. | **L0** | **Part 2 / PR-2E** |
| **K10** | `package/Tb371fcGpu/RouteAGlue.c` | Link-time glue returning `kIOReturnUnsupported`/`NULL`/`-1` for absent iPadOS GOP handoff, `NativeAdrenoAccelerator`, and UFS boot log. | **SM8250 Adreno 650 driver cleanup:** retire unused iPadOS glue alongside per-process GPU SMMU page tables (`CP_SMMU_TABLE_UPDATE`). | **L0** | **Part 2 / PR-2E** |
| **K11** | `scripts/route_a_macos_adt.py` 16 personality-stripped Apple kexts | Retained only as link libraries (`!AppleSMC`, `!AppleOnboardSerial`, `AppleARMPMU`, `AppleEmbeddedTempSensor`, `IOAccessoryManager`, `IOPCIFamily`, `RTBuddy`, etc.). | **IOKit service-tree discipline:** keep non-matching library kexts clean; subclass via `LateMetaClass` whenever an Apple base class must be instantiated. | **L0** | **Part 2 / PR-2B** & **Part 4 / PR-4C** |
| **K12** | `patches/route-a-macos27-lockdown-mode-public-sysctl-12377.patch` | Exposes read-only `security.mac.lockdown_mode_state_public` backed by real `get_lockdown_mode_state()`. | **Clean Darwin 26 / macOS 27.3 public ABI parity** (retain as-is). | **L0** | Retain |
| **K13** | `package/QcaWifi/AirportTest.c`, `package/Tb371fcInput/InputTestSysctl.c` | Opt-in QEMU test radio (`usb-ethernet-as-wifi=2`) and input test sysctl (`kern.tb_input`). | **QEMU-only test harnesses** (keep boot-arg gated, OFF on tablet). | **L0** | Retain |

---

## 2. Part 1–5 Phased Execution & PR Split

Each Part below is split into small, independent PRs verified on an independent Crater CPU devbox (`check_repository.py`, `check_catalog.py`, `check_route_a.py`, plus new host C/C++/Python suites). QEMU and physical tablet runs are recorded separately.

### Part 1 — Read-Only Inventory & Roadmap *(This PR)*
- **PR-1:** Deliver this roadmap (`docs/ROUTE_A_SHIM_REPLACEMENT_ROADMAP.md`), full shim inventory, L0/L1/L2 red-line classification, and Part 2–5 PR plan. Wait for approval before opening Part 2 PRs.

### Part 2 — Uncontroversial Base Hardware Forwarding *(L0, zero Apple identity surface)*
- **PR-2A (Thermal + Non-Colliding SMC Core):** Freestanding SM8250 TSENS v2 (`0x0c263000`/`0x0c265000`, 16+9 read-only sensors verified against Linux v6.12 `sm8250.dtsi` and `tsens-v2.c`) + lock-free MM8013 battery telemetry hook + read-only 168-byte SMC Exchange engine (`Tb371fcSmcService` / `Tb371fcSmcUserClient`, zero collision with `com.apple.driver.AppleSMC`, truthful `FNum=0` and `kPastTheEnd=0xb8`).
- **PR-2B (`LateMetaClass` `AppleSMC` Binding):** Subclass `com.apple.driver.AppleSMC` dynamically (same pattern as `EthernetPort.cpp` / `MacHidInput.cpp`) backed by PR-2A's engine so `IOUSBHostFamily` loads cleanly and `PerfPowerServices` exits key scanning without spinning.
- **PR-2C (Persistent CHRP v1 NVRAM + Unified PM8150 `IORTC`):** Persistent CHRP v1 NVRAM serializer/backend replacing `empty_nvram_proxy()`, plus unifying `Clock.cpp` into `scripts/route_a_tb371fc_rtc/` with NVRAM-persisted epoch offset (never writing PMIC RTC counter).
- **PR-2D (SM8250 APSS Watchdog IOKit Driver + `rng@793000` EL1 Probe & Software AES Audit):** Wire verified APSS WDT (`0x17c10000`) to an IOKit watchdog provider to fix `watchdogd` `SIGTRAP` loops while preserving hang-reset safety; add opt-in read-only EL1 probe for `qcom,prng-ee` (`0x00793000`) before enabling hardware entropy feeding; retain truthful non-UID software AES-256-CBC.
- **PR-2E (Power/Sleep, Audio & Sensor Closure):** USB-PD + charger watchdog, PSCI 1.1 + PDC (`0x0b220000`) suspend/wake (removing `Battery.cpp`'s permanent sleep-prevent assertion), ADSP 32 B APR header & interrupt-driven audio, SLPI clamshell IOKit integration, and Adreno 650 per-process SMMU page tables.

### Part 3 — Local Security Infrastructure *(L1, public kernel crypto only, zero SEP attestation / zero FairPlay/ADI/Anisette)*
- **PR-3A (Honest Non-SEP Local Software KeyStore):** Upgrade `package/Tb371fcKeyStore/` using tablet `TB KEYSTORE` selector traces; serve local software keybag operations via XNU `corecrypto` while keeping SEP-exclusive hardware ops fail-closed and clearly labeled non-SEP.
- **PR-3B (Retire `no_sep_credential.py` Binary Patch):** Replace binary patching of `PlistFile` with truthful `AppleKeyStore` capability refusal or clean OpenDirectory local policy (`;DisabledTags;SecureToken`) without mutating Apple system binaries.
- **PR-3C (Owner `VerifiedRoot` Boot Digest):** Replace `PLACEHOLDER_MANIFEST_HASH` in `pack.py` with an owner-controlled `VROOT01` SHA-384 manifest chain (explicitly non-Apple).

### Part 4 — Standard Public OS Service Foundation *(L0/L1)*
- **PR-4A (Networking, Wi-Fi, Bluetooth & DNS/TLS):** Validate `QcaWifi/Airport.c` on tablet and retire `MacRelay` Wi-Fi join + `network.plist`; implement `SetBTPU`/`SetBTLP` in `QcaBluetooth` to stabilize `bluetoothd`; verify `mDNSResponder`, `timed` NTP, `Certificates.bundle`/`trustd`, and verified HTTPS.
- **PR-4B (Preboot & APFS Cryptex Grafts):** Provision genuine Preboot + APFS cryptex grafts, retiring `cryptex_links()` and removing `cryptexd` from `deny-exec` / `unixnu_absentd.c`.
- **PR-4C (EndpointSecurity, DriverKit & Daemon Hygiene):** Enable `EndpointSecurity.kext` (`endpointsecurityd`), fold DriverKit cache into `make_full_root.py` and drop `dk=0x1001`, fix `usbmuxd` `/var/run` permissions without weakening sandbox, resolve `audiomxd`/`configd` high CPU and `init_featureflags` early abort (`panic_on_crash_disabled=1`).
- **PR-4D (Transparent Runtime Translation & Remaining 41 Tools):** Integrate Sosetta transparent runtime translation (`docs/ROUTE_A_SOSETTA_TRANSPARENT.md`) so `XProtect.app` and notarized apps keep unmodified Apple signatures and pass Gatekeeper, and add Sosetta support for remaining CLI/SMB utilities.

### Part 5 *(Optional, strictly after Parts 1–4)* — Public Plumbing Check on Account / Store Paths
- Verify standard networking, accurate UTC/NTP clock, TLS root trust, local software keychain, and public OS API surfaces on Account/Store launch paths.
- Stop immediately upon reaching Apple server-side hardware attestation gates (SEP/BAA/DeviceIdentity/FairPlay), record exact observed failures in documentation, and report without attempting any bypass or spoofing.
