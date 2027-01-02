# NPU and App Store on macOS 27.3: what is possible

The original studies date to 2026-12-22. The Linux evidence below was updated on 2027-01-02. It does not establish macOS support.
"Inferred" marks our own reasoning. Statements about Apple's private parts come from third parties.

## Conclusions

1. **NPU.** No public Apple API lets us add a compute device to Core ML, Core AI, MPSGraph or Accelerate.
   Unmodified apps get their first real speed-up from the GPU, through Metal (N2, N3 of the
   [graphics plan](ROUTE_A_MACOS_GRAPHICS_METAL_ADRENO.md)). The NPU can only serve programs that opt in.
2. **App Store.** Plan sign-in, purchase and download as not achievable. They depend on an Apple device
   identity that this tablet does not have. Porting work cannot supply it.
3. **Other apps are realistic later:** our own builds, Homebrew, and notarized downloads from developers.

## NPU

| Framework | Devices it uses | Can we add one? |
|---|---|---|
| Core ML | CPU, GPU, Neural Engine [1] | No. `MLCustomLayer` [2] is a hook for an app's own models only |
| Core AI | CPU, GPU, Neural Engine [3] | No documented way |
| MPSGraph, MPS | a Metal device [4] | Only by being a good Metal device. Acceptance of a non-Apple GPU is not known |
| Accelerate, BNNS | CPU | No hook found |

### Backdrop blur evidence

The [open Linux compiler](https://github.com/cyjin-yl/tb371fc-mainline/tree/c68cae74fd32f0a6f53437d1bb6a2f4ccadda5df/npu/compiler)
now records successful runs of other networks on the tablet. Its `glass_gles.py` probe packs eight
64×64 RGBA8 tiles with neighbouring border pixels, runs two depthwise layers and applies a tint while
reading the tiled result. Mesa llvmpipe and the integer software backend matched an independent reference
for every byte at all three boundaries. Running that graph on the physical accelerators remains unverified.

The Linux probe uses blocking transfers. A macOS implementation needs an NPU service,
shared buffer ownership and completion events with Metal. Before dispatching a real effect,
check the pixel format, alpha and colour space, kernel and rounding against the intended output.
Keep other effects on their existing path. Compare the entire transfer, compute and presentation time
against the same scene on the GPU alone. The [display measurements](ROUTE_A_MACOS_METAL_BUNDLE.md)
keep scan timing separate from the rate of visible changes.

### Planned

1. Check the CPU path first. Apple's math libraries contain AMX and SVE/SME code ([Sosetta](SOSETTA.md)), which
   this CPU does not have. If that code runs, every ML framework breaks.
2. Metal compute, then MPS, MPSGraph and Core ML on the GPU.
3. A LiteRT delegate on Linux using the open compiler.
4. The same delegate on macOS, over a separate IOKit service with its own user client. It shares IOSurface
   memory and events with Metal, and it does not appear in the list of Metal devices.
5. A `MLCustomLayer` wrapper for our own models.

An operator that the NPU cannot run is declined when the network is split. A failed run returns an error.

Licence: the Linux driver is GPL-2.0-only and NativeAdreno is MIT. Shared code needs a clean rewrite from a written
description, or a decision by the rights holders, before any coding.

## App Store

Apple's own macOS virtual machines run on real Macs and get an identity from the host's Secure Enclave [5]. Even
there Apple lists media content and services, such as apps, as not available [6]. We have less than such a machine.

| Part | Kind |
|---|---|
| Network, clock, TLS trust, software keychain, WindowServer, Gatekeeper | Ordinary porting work |
| Starting the App Store app and its daemons | Ordinary porting work; not tried |
| Account sign-in and purchase accepted by Apple | Needs Apple device identity (inferred) |
| Secure Enclave keys and attestation [7] | Needs Apple hardware |
| Store receipts [8] and FairPlay licences | Issued by Apple only |

XNU has a hook for encrypted binaries that a separate provider must install. Without it the load fails. That
failure is correct and stays.

### Security.framework on the tablet, 2027-01-02

The full macOS 27.3 root and `owner-smc-01` completed a local file
keychain round trip. The [key check](../scripts/route_a_key_check.c)
also exercises two requests for transient P-256 keys in the logged-in
user session. Build with the macOS SDK and run from that session.

```sh
xcrun clang -arch arm64 -O2 -Wall -Wextra -Werror scripts/route_a_key_check.c \
  -framework CoreFoundation -framework Security -o /tmp/route_a_key_check
/tmp/route_a_key_check
```

The test uses a fixed public message. It sets `kSecAttrIsPermanent`
to false, retains the keys in memory only and logs the provider, stage,
verification flag and numeric error. Exit bits 1 and 2 flag failures
of the default and Secure Enclave requests, respectively. Each request
has a 30-second deadline. Exit 124 indicates a timeout after the last
`begin` line, 125 an alarm setup error.

On the tablet a cross-compiled arm64 build passed strict signature
verification and used the default provider to generate a key, sign and
verify the message. With `kSecAttrTokenIDSecureEnclave` the second
request timed out while the screen was locked. A previous unbounded run
was interrupted after more than 100 seconds. Neither run exported a
key or contacted an account service through the test.

On 2027-01-03 (UTC+8) the same check ran on `owner-smc-04` immediately
after six visible AppKit window tests in an unlocked session. The default
provider again verified the signature with error 0. The Secure Enclave
request again timed out with status 124 after 30 seconds. Unlocking the
local desktop alone did not resolve the timeout.

In a separate twelve-minute observation, `akd` recorded 16 key pair
generation failures, four DeviceIdentity certificate failures and 12
occurrences of `NSOSStatusErrorDomain` code `-26276`. The two
`com.apple.ctkd` jobs differ. The system job stayed running. The
user job aborted during bookmark resolution. At the time of one
crash CarbonCore logged a duplicate `FileIDTree` device entry for
the root device. The stack includes `FSNode_VolumeMounted` and
`FSNodeStorageGetAndLockCurrentUniverse`. The system and Data APFS
mounts had distinct device identifiers, volume UUIDs and containers.
In a follow-up on `owner-smc-03`, `getmntinfo`, `statfs` and
`getattrlist` agreed in both the system and logged-in user contexts.
The root and Data filesystem IDs were `0x1000002:0x1a` and
`0x1000005:0x1a` respectively. The duplicate entry logged by
CarbonCore referred to `0x1000002` twice. These queries cover the
mounted state after login. The registration sequence is still open.
The relationship between the user agent crash, the timeout and
Apple Account sign-in is unresolved.

On `owner-smc-05` the `/.vol/<device>/2` and `/.vol/<device>/@`
lookups both returned the requested device and inode 2 for each of the
two volumes. `/private`, `/Library` and `/System/Library/Caches` matched
their respective Data paths by device and inode. Following `..` from
each returned the corresponding parent on the system volume.
The user `ctkd` job still reported signal 6 at run 16.

### Compare empty keychain queries

Build [dp_empty](../scripts/route_a_dp_empty.c) with the macOS SDK. Run
it without arguments in the logged-in user's session. Each run generates
one random UUID and uses it for both the service and account of a
`kSecClassGenericPassword` query. The two calls to
`SecItemCopyMatching(query, NULL)` differ only in
`kSecUseDataProtectionKeychain`. Both limit the match to one item, disable
authentication UI and request no result fields. The program prints only
the selector and numeric status.

```sh
probe_dir=$(mktemp -d)
xcrun clang -arch arm64 -mmacosx-version-min=27.0 -O2 \
  scripts/route_a_dp_empty.c -framework CoreFoundation -framework Security \
  -o "$probe_dir/dp_empty"
codesign --verify --strict "$probe_dir/dp_empty"
rc=0
"$probe_dir/dp_empty" || rc=$?
printf 'exit=%d\n' "$rc"
```

On 2027-01-03 (UTC+8) two runs on the same `owner-smc-09` saved-entry
boot returned the expected `errSecItemNotFound` for each selector.
Both ran as the logged-in user. The console session was locked for the
first run and unlocked for the second. Each invocation generated a fresh
UUID and produced the same two status lines and exit code.

```text
dp=0 status=-25300
dp=1 status=-25300
exit=0
```

Exit bits 1 and 2 flag an unexpected status for `dp=0` and `dp=1`,
respectively. Exit 64 rejects arguments, root or mismatched real and
effective user IDs. Exit 124 indicates a 15-second per-call timeout and
125 a setup failure. This checks only how the two empty queries complete.
Access to stored items, key generation and account sign-in require separate
evidence. On this boot the user `ctkd` job still reported signal 6 after
17 runs.

The tested arm64 executable had SHA-256
`0e8a0ab6d41a966413cdd14da370df0048c11d69fbd5382a1dd74dae73718782`.

| Capture | SHA-256 |
|---|---|
| Locked | `6f35819298176f18e0b50b0054eb0cc159bd75e0939421dd79439dea03a8f0a9` |
| Unlocked, UID 501 | `434ba09784aa87a2cf6bd726be0efaea087f184bf21c8f8c51d66125a63f91fe` |

### Volume registration and bookmarks

Build the [read-only probe](../scripts/route_a_volume_check.m) with the
macOS SDK and run each case in a new process in the local user session.
It checks fixed system paths and creates bookmarks in memory.

```sh
probe_dir=$(mktemp -d)
xcrun clang -arch arm64 -mmacosx-version-min=27.0 -O2 -Wall -Wextra -Werror \
  -fobjc-arc scripts/route_a_volume_check.m -framework Foundation \
  -o "$probe_dir/volume_check"
codesign --verify --strict "$probe_dir/volume_check"
for mode in identity B C A D E F paths; do
  "$probe_dir/volume_check" "$mode"
  printf 'case=%s exit=%d\n' "$mode" "$?"
done
```

On `owner-smc-05` all eight processes exited 0. The arm64 executable
had SHA-256 `ab7d6b5cce699b07353d590b978adb5fe313a4bc4da798528ca0065f14d1b9fa`.
The probe saw `rosp=2`, `statfs_no_data=0` and distinct System and Data
FSIDs as above. With both `MNT_WAIT` and `MNT_NOWAIT` each mount point,
device and FSID occurred exactly once. Both volumes returned `groups=0`,
`ext=0` and `root_data=0`. Data also set `nobrowse=1`. `fsgetpath` and
descriptor path lookups preserved the object identities.

| Case | Operation | Result |
|---|---|---|
| A, B, C | Resolve root twice, root then Data, Data then root | All fresh |
| D | Resolve `/private` and `/System/Volumes/Data/private` | Both stale, both resolved to `/private` with the expected device and inode |
| E, F | Enumerate volumes with and without hidden volumes before B | All fresh |

The probe did not reproduce the abort. In the `owner-smc-06` control,
`launchctl print user/501/com.apple.ctkd` reported 14 runs and signal 6.
The system job was still in its first run. A verified HTTPS request to
`idmsa.apple.com` returned HTTP 200. Native Apple Account sign-in remains
unresolved.

### Account network checks on owner-smc-08

On 2027-01-03 (UTC+8), Wi-Fi on `en0` held the default route. Two
timestamp samples agreed with the workstation at one-second resolution.
The tablet issued a GET of `/` to each of the four [Apple Account
hosts](https://support.apple.com/en-us/101555). All four TLS verification
results and curl exit codes were 0.

| Host | HTTP status | Seconds through TLS setup |
|---|---:|---:|
| `account.apple.com` | 403 | 0.541 |
| `idmsa.apple.com` | 200 | 0.487 |
| `appleid.cdn-apple.com` | 302 | 0.126 |
| `gsa.apple.com` | 404 | 0.577 |

These were unauthenticated requests to the site roots. User `ctkd`
reported 15 runs with signal 6.

### Replay a fresh bookmark on macOS

[volume_replay](../scripts/route_a_volume_replay.m) accepts fixed system
directories. Run it as the logged-in user. `warm` creates and resolves the
bookmark in one process. `cold` and `worker` receive a new bookmark through
an anonymous pipe from a copy of the same executable. The parent resolves it
on its main thread or a worker, respectively. `carbon` adds the deprecated
public File Manager calls before the first resolution. Each successful
resolution feeds its URL into the next round, for three rounds in total.

```sh
probe_dir=$(mktemp -d)
xcrun clang -arch arm64 -mmacosx-version-min=27.0 -O2 -fobjc-arc \
  scripts/route_a_volume_replay.m -framework Foundation -framework CoreServices \
  -o "$probe_dir/volume_replay"
probe="$probe_dir/volume_replay"
codesign --verify --strict "$probe"
"$probe" parents
for path in root data private dprivate library dlibrary caches dcaches systemlib dparent
do
  "$probe" cold "$path"
done
"$probe" warm private
"$probe" worker private
"$probe" carbon private
```

On `owner-smc-08` all 39 resolutions reached the original device and file
ID. All 27 firmlink resolutions stayed stale through both re-creations.
The 12 controls on `/`, Data and the two `System/Library` directories were
fresh. In all six `parents` comparisons the parent ID matched the physical
Data directory while `..` reached the System parent. `carbon private`
returned 1 and the other 13 tests exited 0. `FSPathMakeRef` succeeded for `/private` before and after
returning `-50` for `/` and Data. Neither failure reached `FSRefMakePath`.
The probe completed without an abort. The original source in `42dc170`
produced the tested executable with
SHA-256 `95b68ca671f54ddc4991beb72f1e0e9ffce0f7a0f4ae3abd1d273723ca7ab371`.

The following additional controls run in separate processes without creating
bookmarks. Run the same build on a reference Mac for comparison.

```sh
for volume in root data
do
  for order in root-first child-first
  do
    rc=0
    "$probe" "$order" "$volume" || rc=$?
    printf 'order=%s volume=%s exit=%d\n' "$order" "$volume" "$rc"
  done
done
```

`root-first` begins with the original `FSPathMakeRef` call. `child-first`
starts at `System` on the selected volume and asks `FSGetCatalogInfo` for
its parent reference after checking the device numbers. Both modes try the
root with a directory output pointer, with a final `/.`, and once more with
the original arguments. A successful `op=parent` plus a direct `-50`
isolates the path-to-reference conversion. A difference by order suggests
first-use state. A failure shared by a reference Mac weakens the case for
a TB371FC-specific mount issue. `-50` alone cannot establish a duplicate mount.
Exit 1 flags a failed call or object comparison. Inspect `stale` separately.

#### Volume root controls on owner-smc-09

On 2027-01-03 (UTC+8), all four locked-session processes reached
`stage=done rc=1`. Each made four direct `FSPathMakeRef` calls on its
volume root. Both original calls, the directory output variant and the
final `/.` variant returned `-50` in every process.

| Volume | First lookup | Direct calls returning `-50` | Child `same` | Parent `same` | Returned root (hex device, decimal inode) |
|---|---|---:|---:|---:|---|
| `/` | `root-first` | 4/4 | 1 | 1 | `1000002:2` |
| `/` | `child-first` | 4/4 | 1 | 1 | `1000002:2` |
| `/System/Volumes/Data` | `root-first` | 4/4 | 1 | 1 | `1000005:2` |
| `/System/Volumes/Data` | `child-first` | 4/4 | 1 | 1 | `1000005:2` |

All four processes reported `same_volume=1` for the `System` directory.
`FSGetCatalogInfo` supplied each parent reference and `FSRefMakePath`
resolved it to the correct root.
The 16 direct failures account for all four exit codes. The observed failure
is specific to obtaining the reference from the root path in these tests.
The link to the `ctkd` abort remains open. Running the same four commands
on a reference Mac with the same OS build would test whether the legacy API
also returns `-50` there.

Source `fa9cc93` produced the tested arm64 executable with SHA-256
`63893e73d19a1b916d65d7f16a5efa055d038dc9643f072cbf37a2a5115f7c64`. The capture had SHA-256
`48d2f646ccf1452c0969b158de1a748bae51df9f5eae3abed56599fda64ba393`.

#### Resolve a bookmark after successful parent lookups

`carbon private` encountered two failed direct root conversions. The
following controls use the successful child-to-parent route in the same
process that resolves a fresh bookmark. Each invocation receives the
bookmark from a new helper. The main thread verifies the selected parent
references in order, then starts the same worker used by `worker private`.
The baseline `worker` skips the parent checks.

```sh
for mode in worker worker-root worker-data worker-root-data worker-data-root
do
  rc=0
  "$probe" "$mode" private || rc=$?
  printf 'mode=%s exit=%d\n' "$mode" "$rc"
done
```

In the four added modes, look for `op=parent` with `same=1` for each
requested volume, then `stage=parents_checked` before `stage=resolve`.
A failed parent check stops the run before the worker starts. Compare the
last stage, `stale`, `op=bookmark` identity and exit status across orders.
For an order-dependent failure, repeat that mode with `dprivate` (the
physical Data path) and `systemlib` (a previously fresh control). A stale
bookmark can still resolve to the expected object and exit 0.

The Crater arm64 build has SHA-256
`117b3cb1ced109c2165083e19288bdc8001d0dba0e5595c17db6282c08a4c67e`.
The new combinations await native execution.

### Planned

1. One matched kernel and root in which launchd keeps a small set of Apple daemons alive.
2. Real clock, writable data volume, network link, then one HTTPS request with certificate checks.
3. Our own command-line builds, then a Homebrew package [9]. Homebrew would treat this as unsupported hardware.
4. A notarized app [10] that starts with its files and signature unchanged. Rewriting an app breaks its signature,
   so use the run-time instruction path, not a rewritten copy.
5. Optional: open the App Store and write down the first failure. This is not a milestone.

Owner's note: Apple's macOS Tahoe licence limits use to Apple-branded computers [11]. The macOS 27 licence was not
read. This page makes no claim of licence compliance.

## What we will not do

- Imitate an Apple device identity: no invented serial or chip number, no copied identity, no forged attestation.
- Publish a Neural Engine service, or describe the NPU as one.
- Forge receipts, decrypt FairPlay content, or replace its provider.
- Present the NPU as a Metal device.
- Forward ML work from QEMU to the host.
- Report a completion for work that did not run.

## Next checks

| Check | Answers |
|---|---|
| `MLModel.availableComputeDevices` on 27.3 with no Neural Engine present | Does Core ML report only what exists? |
| Fixed BLAS, BNNS and CPU-only Core ML set, counting illegal instructions | Is the CPU path safe? |
| The N0 metallib probe on the MPS and MPSGraph libraries | Do their shaders compile for A650? |
| `MPSSupportsMTLDevice` with our device | Do MPS and MPSGraph accept it? |
| One compiled network from a legitimate source, on Linux | Can the NPU do useful work at all? |
| One HTTPS GET with certificate checks on 27.3 | Are network, clock and trust working? |
| One unmodified notarized command-line tool | Do third-party signatures pass? |

## Sources

Read on 2026-12-22 by the study.

1. <https://developer.apple.com/documentation/coreml/mlcomputedevice>
2. <https://developer.apple.com/documentation/coreml/mlcustomlayer>
3. <https://developer.apple.com/documentation/CoreAI/ComputeUnitKind>
4. <https://developer.apple.com/documentation/metalperformanceshadersgraph/mpsgraphoptimization>
5. <https://developer.apple.com/documentation/virtualization/using-icloud-with-macos-virtual-machines>
6. <https://support.apple.com/en-us/120468>
7. <https://support.apple.com/guide/security/sec8a37b4cb2/web>
8. <https://developer.apple.com/documentation/appstorereceipts/validating-receipts-on-the-device>
9. <https://docs.brew.sh/Installation>
10. <https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution>
11. <https://www.apple.com/legal/sla/docs/macOSTahoe.pdf>
