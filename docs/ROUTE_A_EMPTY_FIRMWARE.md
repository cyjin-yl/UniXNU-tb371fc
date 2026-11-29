# Synthetic firmware inputs for retained security providers

The ordinary ARM64 QEMU fixture now provides an empty firmware variable namespace, a valid empty CHRP v2 NVRAM bank, and an explicit SHA-384 method declaration. These inputs repair three successive failures observed while executing the unchanged retained AppleImage4 component. They do not alter the component's instructions, NVRAM parser, variable permissions, or cryptographic results.

## Firmware contract

The root device tree contains exactly one empty `/options` node. Its only encoded property is its name. The existing `/chosen` node receives these payloads:

| Property | Payload |
| --- | --- |
| `nvram-bank-size` | 32-bit little-endian integer, 8192 |
| `nvram-bank-count` | 32-bit little-endian integer, 1 |
| `nvram-current-bank` | 32-bit little-endian integer, 0 |
| `nvram-proxy-data` | Complete 8192-byte CHRP v2 bank |
| `crypto-hash-method` | NUL-terminated `sha2-384` |

The single bank and generation zero describe this synthetic firmware. No persistent controller or secure system partition is advertised. The variable area contains no records, including nonce, key, local-policy, or hardware-identity values. The existing QEMU model and compatible strings remain explicit.

`scripts/minimal_empty_nvram.py` builds the bank deterministically. It places the 32-byte Apple `2nvram` header at offset zero and the 16-byte `2common` partition header at offset 32. CHRP partition lengths are little-endian counts of 16-byte blocks. Header checksums fold carries into eight bits; the stored Adler32 covers bytes 20 through the end of the bank. The 8144-byte common variable area is zero. The resulting bank SHA-256 is:

```text
84e4c4ebdda4365ec97142d0301dc9c140b0ee3925ce4e77a9da1f8c2d4c6810
```

The helper also accepts aligned boundary sizes for parser tests. The boot fixture always uses the documented 8192-byte v2 layout. The complete generated ADT remains inside its existing 12 KiB bound, and the NVRAM helper source joins the execution input identity checks.

## Why these inputs are required

The retained Image4 expert initializes its context by looking up named registry paths. Its property reader later dereferenced the missing `/options` entry. Providing that actual namespace allowed execution to reach the native NVRAM driver, which then rejected the absent bank properties.

The actual prepared `IONVRAM.cpp` requires all three integer properties as OSData, not just a proxy byte array. `IONVRAMCHRPHandler.cpp` requires the provided image length to match the bank size, validates its headers and Adler32, and scans the common partition for variable records. The helper follows those checks rather than changing them.

After the valid empty bank was consumed, the retained expert rejected an empty hash-method name. Its actual property reader obtains `crypto-hash-method` from `/chosen` as OSData. Its selector accepts exactly `sha1` or `sha2-384`; the latter selects its implemented SHA-384 method. The synthetic fixture now explicitly selects that method. The pinned 24A446 j820ap manifest also uses 48-byte digests for KernelCache, DeviceTree, OS, and RestoreRamDisk. This consistency is not a claim that the synthetic firmware or modified collection has an Apple boot signature.

## Source and parser validation

The actual prepared sources examined were:

| Source | SHA-256 |
| --- | --- |
| `iokit/Kernel/IONVRAM.cpp` | `f295f59b8a55a50f997a64ed66383f5c2452433de84c856491c58fadf465f69e` |
| `iokit/Kernel/IONVRAMCHRPHandler.cpp` | `1cf2f60fbd4c37bfbdcb6d0a7a4843292d180d423d30425f12202907deb27643` |
| `iokit/Kernel/IONVRAMV3Handler.cpp` | `34070fc294077f7a6494de3f4d94d97e2b416e4e18ec59cef66edcaaf0ff5677` |

The Apple and common signature constants were independently checked in [Apple's fixed xnu-7195.141.2 source](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-7195.141.2/iokit/Kernel/IONVRAM.cpp), SHA-256 `a7ee3bb4bd52478518a1a42b0cdf64b5f8d260f4c34a92e640462d323160d4a0`.

A separate host harness extracted the unchanged actual parser function bodies and passed 22 checks under AddressSanitizer and UndefinedBehaviorSanitizer: 11 each for the 8192-byte bank and a 64-byte boundary bank. It checks valid dispatch/layout, zero variable conversions, each absent integer property, wrong property type, image-length mismatch, corrupted header checksum, and corrupted whole-bank Adler32. The corrupt Adler32 invokes the actual panic path.

The tests also retain a parser detail: overlong and zero-length partitions stop its walk without selecting a common region, but the parser still returns success. Those cases are not described as parser rejection. The generated valid bank selects an in-bounds common region. Host allocation and registry substitutes do not enter the native build. LeakSanitizer was disabled after its unsupported ptrace-environment failure; the original failure is retained, and address/undefined-behavior instrumentation stayed enabled.

All 61 existing entry/firmware tests pass with explicit assertions for the sole empty options node, four NVRAM payloads, fixed bank digest, empty variable area, exact method string, and ADT bound. Source and catalog checks also pass.

## Actual execution

The same 95,010,816-byte ordinary collection was used throughout the final firmware changes, SHA-256 `b9f74dbdde8a78e45f66d57537197fb800d1cb70a66ccdb2df2fcb7690f88631`. It was emitted through the public CLI, materialized by the unchanged DarwinBoot C loader, then executed by the collection entry adapter on QEMU Cortex-A76.

| Run | Newly supplied firmware input | Observed next boundary |
| --- | --- | --- |
| boot025 | Earlier fixture | Null Image4 IORegistryEntry receiver for `/options` |
| boot026 | Empty `/options` | `IONVRAMCHRPHandler creation failed` |
| boot027 | Valid empty CHRP bank and all required properties | Image4 rejected empty `crypto-hash-method` |
| boot028 | Explicit supported SHA-384 method | Native `trust_cache_runtime_init`: `amfi interface not available` at `kern_trustcache.c:597` |

The final two runs observed the unchanged kernel entry instruction and captured complete debugger snapshots. The later trust-cache check establishes progress beyond the earlier Image4/NVRAM failures; it is also the next real blocker. Inputs rechecked unchanged and temporary observation breakpoints were removed.

[The evidence summary](evidence/route-a-empty-firmware-20261129.json) binds the sources, host checks, kernel/load identity, and each execution receipt. Darwin userspace, operating-system boot, persistent NVRAM, and TB371FC hardware execution remain unverified. The ordinary Image4 nonce API still returns unsupported status 8 because no PPL/TXM nonce backend has been implemented.
