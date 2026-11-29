# Ordinary ARM64 owner init and DEVELOPMENT trust-cache input

This package builds a self-owned static PID 1 program for a normal XNU
`exec` of `/sbin/launchd`. It prints the result of real Darwin system calls
and stays alive. The program is not Apple launchd and does not provide the
Apple userspace service stack.

The current result is **host-qualified input**, ready for the separate XNU
boot owner. The executable has not yet been observed executing in a guest,
and no AMFI acceptance is claimed. The boot owner has independently created
a 64 MiB APFS image, verified it, and extracted `/sbin/launchd` back with the
same executable hash. That image's creation and guest loading belong to the
boot owner's separate receipt.

## Exact outputs

The frozen runtime directory is:

```
/work/continuation-20261127-triline-unixnu/xnu-static-init-linux-11e
```

| Relative path | Bytes | SHA-256 |
| --- | ---: | --- |
| `build01/launchd` | 33,161 | `766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b` |
| `original-static01/original-static.member` | 85,177 | `dc3642e0b44bcb3912126b19770cffcf07b9fb40f7196df32d54bb54acc0550a` |
| `original-static01/original-static.module` | 85,152 | `04bdc9923ba0fa73e3aeb18fc62d3a3eba10a0583b10d767a9ac3482072f0cfe` |
| `engineering-input01/owner-init.engineering.tc` | 46 | `2da6b351ca2301c053ff2324ffdeab7fc2583f03d7dcb9eaa6ee52236952ad9b` |
| `engineering-input01/TrustCache.bin` | 85,214 | `3e251e301a4ce36899572bd5f13de0c37eb239b2a8f57d9d2dd6594f51305606` |

The source package includes code and receipts. It does not redistribute the
Apple member, its extracted module, the combined binary containing it, or
any Apple executable. Generated private runtime inputs stay at the paths
above. The extracted original module is byte-identical to its IM4P payload.

## Executable and syscall contract

`route_a_init.S` is assembled with the already available clang-24:

```
--target=arm64-apple-ios27.0 -mcpu=generic
```

`build_static_macho.py` requires a single relocation-free ordinary ARM64
object section, an entry at offset zero, and a defined end-of-code symbol.
It refuses external undefined imports or any relocation. The output is a
Mach-O `MH_EXECUTE` with ordinary ARM64 subtype ALL, RX `__TEXT`, read-only
`__LINKEDIT`, and a no-access 4 GiB `__PAGEZERO`. There is no dynamic loader,
dylib dependency, chained fixup, encryption command, or arm64e instruction.

The `LC_UNIXTHREAD` command is 288 bytes: ARM_THREAD_STATE64 flavor 6,
count 68, PC `0x100004000`, and initial SP zero so XNU supplies its normal
stack. The program aligns its live stack to 16 bytes before using it.
This uses the actual kernel's static-executable path: its `LC_MAIN` handler
requires a dynamic loader and would not be a substitute for this entry.
The payload is position independent; all code and string references are
relative and require no runtime relocation.

| Operation | Darwin syscall | Checked behavior |
| --- | ---: | --- |
| Open `/dev/console` | 5 | `O_RDWR=2`; preserve the actual returned fd or errno |
| Get PID | 20 | Print the returned PID, not a hard-coded PID |
| Write | 4 | Handle partial progress and EINTR; preserve cursor/count across the syscall |
| Delay or park | 93 | `select(0, NULL, NULL, NULL, timeout)`; real five-second waits or an indefinite park |

The ABI is x16 for the syscall number, `svc #0x80`, argument registers x0
onward, and carry set for an error. XNU may replace x1 on return, so the
write helper keeps its cursor and remaining length in x23/x24. The
`user64_timeval` is initialized in aligned stack storage on every wait.
PID 1 is never deliberately exited.

Successful output starts with `ROUTE_A_OWN_INIT_EL0 getpid=0x`, followed by
the actual value. Subsequent successful delays print
`ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x`. Console-open, getpid, and select
errors have distinct markers. The console-open fallback tries inherited
stdout while retaining and reporting the original open error. The root
image must contain `/dev` for the existing native devfs mount.

The exact source pins for syscall dispatch, `kern_exec`, `mach_loader`,
thread state, code-signature layout and trust-cache code are in
[`evidence/source-pins.json`](evidence/source-pins.json). The executed
compiler arguments and tool hashes are in
[`evidence/build01-result.json`](evidence/build01-result.json).

## Real ad-hoc code integrity, explicit identity

The builder produces a SHA-256 CodeDirectory version `0x20400`, with
CS_ADHOC only, platform zero, no TeamID, no entitlements, no CMS identity,
and no invented platform permission. Its identifier is
`org.route-a.owner.init.11e00`.

```
CodeDirectory SHA-256:
57862b7cc10d1678da38a5c3ae438999b036488c76e706669e1a124a0c9fe4cf

20-byte cdhash:
57862b7cc10d1678da38a5c3ae438999b036488c
```

`verify_static_macho.py` independently checks the load-command inventory,
segment protections and extents, thread state, signature boundaries,
CodeDirectory fields, and all eight sealed 4 KiB pages. Modified header,
code, padding, and signature-hash samples were all rejected. The bounded
472-byte code region decodes as 118 ordinary ARM64 instructions, with no
PAC/AUT/BTI instructions and six Darwin SVC sites. The object has no
relocations or undefined imports.

The available `/usr/bin/codesign` was identified as a 214-byte build shim
that returns success. It was not used. The actual signature bytes are
constructed by the checked builder and verified by the separate verifier.
These checks establish the file's integrity and layout; the guest's real
AMFI still decides whether the executable is trusted.

The full-section llvm-objdump output also visits embedded string literals
after the bounded code region and emits invalid-instruction diagnostics
there. Both stdout and stderr are preserved. The bounded instruction audit
does not treat those literal bytes as instructions.

## Existing DEVELOPMENT engineering-cache policy

The trust-cache input is bound to this ordinary native input:

```
native-lifecycle001/kernel.fileset-input.macho
SHA-256 15db725e2992a56354e7ad9912230b1d8236c2563913fe74d4b6d8d114ee70c3
```

The prepared source and actual object recipe use DEVELOPMENT. More
directly, the actual native `_trust_cache_runtime_init` writes the runtime
configuration as `second_static=false`, `engineering=true`, and
`legacy=false`. Complete function boundaries were taken from
LC_FUNCTION_STARTS and symbols, not a guessed instruction window:

| Native function | Address | Bytes | Full-function SHA-256 |
| --- | --- | ---: | --- |
| `_trust_cache_runtime_init` | `0xfffffff00788501c` | 240 | `f64603712761a5e4b6a3f83aac6b0a5cd13fb72ee8c9bf30ab5f461c1c003a76` |
| `_load_static_trust_cache` | `0xfffffff00788597c` | 968 | `915412a4b4e709bade1c2319f373940ff2940fddcc847d490fdffe22db5233fd` |

The full record is
[`evidence/native-trustcache-contract02.json`](evidence/native-trustcache-contract02.json).
An earlier runtime inspection used an incorrect section index and fallback
window lengths; its `native-trustcache-contract.json` remains in the
runtime directory but is superseded by `contract02` and is not used here.

The existing native loader obtains `/chosen/memory-map/TrustCache`. Its
first module is Static; subsequent modules are Engineering under this
configuration. We preserve the first original module and put the owner's
entry only in the second module. We do not change the runtime
configuration, `pmap_in_ppl`, AMFI policy, global code-signing enforcement,
or any Image4 decision. The dynamic manifest-validated cache loading API
is not replaced or relaxed by these preparation scripts.

The owner's module is version 1: a 24-byte header followed by one 22-byte
entry. It contains the actual init cdhash, hash type SHA-256 (`2`), and
flags zero. The UUID is `d3b49d48-2995-5267-a605-4d02b022007a`. It declares
no Apple identity, platform status, launch constraint or entitlement.

## Original 24A446 member provenance

The pinned restore archive is:

```
https://updates.cdn-apple.com/2026FallFCS/6074e110-d48d-40c2-b0e8-b611520941a3/iPad17,1,iPad17,2,iPad17,3,iPad17,4_27.0.1_24A446_Restore.ipsw
```

The archive is 11,654,176,243 bytes. The exact member is
`Firmware/043-68950-668.dmg.aea.trustcache`, corresponding to the original
OS image `043-68950-668.dmg.aea`. Its BuildManifest SHA-384 digest is:

```
5b833188b0b3df1095af18c795d616542489369f53ba4f731986140b893dd9a54d03b0b95aad5762b0020aeb9376f8a5
```

`extract_original_static.py` used six bounded HTTPS range requests with
TLS verification and strict HTTP 206/Content-Range checks. It transferred
157,815 bytes including ZIP tail and directory metadata. It did not
download the OS image or the entire IPSW. It checks the unique central
directory entry, matching local header, deflate extent, uncompressed
length, and ZIP CRC. The digest above matches the preserved complete
85,177-byte IM4P member; it does not match the extracted payload alone.

The IM4P type is `trst`; its unchanged raw payload is a version 2 module
with 3,547 entries and UUID `c401efec1aa24318b4b0cbd4296ff5d8`. The
extraction records origin and byte integrity, not a new claim that CMS or
IM4M authentication has been performed. Every HTTP range, length, hash,
ETag and digest domain is preserved in
[`evidence/original-static01/ranges.json`](evidence/original-static01/ranges.json).

The first remote dispatch was reported queued and no launch artifact was
observed. The recorded retry ran in tmux pane `%1590`. The extraction
creates its output directory exclusively before any network access, so a
late duplicate cannot repeat the transfer or overwrite qualified output.

## Loader handoff

`make_engineering_input.py` verifies the pinned original receipt and exact
module hash, verifies the signed init, and requires the exact native
configuration report. A changed original module and wrong native policy
were both rejected. Its manifest is
[`evidence/engineering-input01/manifest.json`](evidence/engineering-input01/manifest.json).

The combined input starts with `uint32 count=2` and offsets `16, 85168`.
The first module is the unchanged original 85,152-byte module. The last
46 bytes are the separate owner Engineering module. The loader must
allocate actual guest RAM for the 85,214-byte input and publish a
16-byte little-endian `<QQ` physical-address/length pair as the
`TrustCache` property in `/chosen/memory-map`. No physical address is
guessed or preselected in this package.

If a later native relink changes the whole-file hash, its boot owner must
verify the same trust-cache code/configuration in that actual candidate.
The prepared receipt binds the inspected native; it does not silently
qualify every later candidate. If the real provider rejects an input or
exec, preserve that result and diagnose the actual policy or ABI boundary.

## Reproduction without rebuilding XNU

The pure builders accept explicit paths. For example, in a fresh output
directory and using the qualified clang:

```sh
clang-24 --target=arm64-apple-ios27.0 -mcpu=generic \
  -c route_a_init.S -o init.o
python3 build_static_macho.py init.o launchd
python3 verify_static_macho.py launchd --output verification.json
```

`run_build.py` is the exact recorded environment-specific build recipe. It
uses the existing `/work/route-a-continue-20261123/toolchain/llvm/bin/clang-24`,
Capstone, and llvm-objdump. It refuses to reuse its sibling `build01`
directory and writes a complete receipt. Do not rerun it over the frozen
runtime output. The input extraction script similarly requires the
existing pinned `/work/ipados27/raw-input-provenance.json` and
`/work/ipados27/BuildManifest.plist` and refuses an existing
`original-static01` directory.

Once the original member has been separately obtained and verified:

```sh
python3 make_engineering_input.py \
  --static-module original-static01/original-static.module \
  --static-receipt original-static01/ranges.json \
  --init build01/launchd \
  --native-contract native-trustcache-contract02.json \
  --out engineering-input01
```

The independent review by the UFS agent found no blocking syscall ABI,
entry/load-command, or CodeDirectory-boundary issue in the frozen source.
It was a read-only source/format review, not a guest execution or AMFI
authentication test. The XNU boot owner alone integrates the root image,
cache RAM allocation and normal exec, and records the observed outcome.
