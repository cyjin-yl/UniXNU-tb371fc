# Ordinary collection emission, loading and execution

The public tools now reproduce the collection stages used by the Route A
continuation: prove and convert the selected retained providers, emit an ordinary
ARM64 `MH_FILESET`, materialize its RAM image through the existing DarwinBoot C
loader, and observe the real kernel in QEMU. Emission, loading, kernel execution,
filesystem mounting and userspace execution remain separate qualifications.

The recorded ordinary kernel executes retained CoreCrypto and Image4 startup,
enters the original AMFI initializer, and reaches VM protection finalization.
The current runtime boundary is an unchanged contiguous-hint assertion when a
coalesced read-only region overlaps the native kernel's already protected
`__TEXT`. That assertion is not removed. The APFS extension described below is
qualified through emission and loading; these records do not establish a root
mount, an `exec`, Apple userspace, or TB371FC hardware operation.

## Inputs and fixed source preparation

These tools consume an already built ordinary native kernel. They do not claim
to reconstruct that native build from the collection command. The measured
native includes the documented Image4/IOService ABI implementation, the larger
kernel stack and the retained CoreCrypto startup owner. The owner check examines
the actual native `OSKext::start` calls before emission and execution.

Use XnuPrelink revision `34c80648e10bb08c13c44502e165fab37342049f` with these
repository patches applied without fuzz:

1. `patches/xnuprelink-native-arm64-offset.patch`
2. `patches/xnuprelink-entry-bti-identity.patch`
3. `patches/xnuprelink-fileset-reference-view.patch`
4. `patches/xnuprelink-reference-vtable-identity.patch`
5. `patches/xnuprelink-route-a-reviewed-symbols.patch`

The builder verifies the resulting source and fixture inventory against its
fixed SHA-256 pins. It also verifies the pairing map's exact original/native
image identities and the matcher signature. A newly built native or a changed
review fixture requires a fresh map; an old map is not accepted by name alone.
The original target remains the stripped 24A446 iPad kernel collection. Named
macOS collections supply reference evidence and are not substituted as the
target kernel or provider payload.

## Commands

Run every output into a new directory outside the repository. The placeholders
below denote owned, locally available inputs; no Apple image is distributed in
this repository.

```sh
python3 scripts/build_route_a_fileset.py \
  --kernelcache ORIGINAL_24A446_KERNELCACHE \
  --native ORDINARY_NATIVE_MACHO \
  --map FRESH_PAIRING_MAP_JSON \
  --xnuprelink PATCHED_XNUPRELINK_DIRECTORY \
  --root com.apple.security.AppleImage4 \
  --root com.apple.driver.AppleMobileFileIntegrity \
  --root com.apple.security.Image4 \
  --root com.apple.filesystems.apfs \
  --early-amfi \
  --output NEW_EMISSION_DIRECTORY

python3 scripts/load_route_a_fileset.py \
  --kernelcache NEW_EMISSION_DIRECTORY/kernelcache.plain.macho \
  --sources PINNED_DARWINBOOT_LOADER_SOURCES \
  --output NEW_LOADER_DIRECTORY --cc cc

python3 scripts/probe_route_a_fileset_entry.py \
  --kernel NEW_EMISSION_DIRECTORY/kernelcache.plain.macho \
  --loaded-image NEW_LOADER_DIRECTORY/kernel.load.bin \
  --loader-report NEW_LOADER_DIRECTORY/report.json \
  --seed-file REGULAR_256_BYTE_SEED_FILE \
  --output NEW_BOOT_DIRECTORY --observe-lifecycle --timeout 55 \
  --clang AARCH64_CAPABLE_CLANG --linker ld.lld \
  --objcopy llvm-objcopy --qemu qemu-system-aarch64
```

The GDB socket uses the output directory, so keep that absolute path short.
The execution fixture has one Cortex-A76 CPU, 512 MiB RAM, a GICv3 and PL011.
There is no physical board, network device or attached disk in this command.
The ADT describes QEMU and includes a captured entropy seed, an empty variable
namespace with valid synthetic CHRP backing, and the reviewed Image4 hash
algorithm. It does not impersonate an iPad's device identity.

## Checked collection boundaries

`route_a_fileset_image.py` independently reads the aggregate header and member
headers. Member offsets are absolute collection offsets. A read-only aggregate
section cannot establish instruction ownership, even if its section flags
contain instruction attributes; provider code must belong to the corresponding
member's executable section. Function starts must terminate and remain within
that member's code. Indexed header addresses and member mappings must agree.

`route_a_fileset_providers.py` uses the existing CFG proof and LLVM oracle for
each selected provider. Declared function starts are tentative proof inputs, not
a blanket executable classification. Known inline data pools retain their
ownership. Every conversion checks its exact original instruction and width;
duplicate, unaligned, out-of-range or stale edits fail. No diagnostic success
stub is supported. PACGA is rejected because the EL0 SVC lowering is not the
kernel's EL1 ABI.

The emitter retains the complete dependency closure. It relocates actual native
branches and chain sites, writes ordinary pointer metadata while preserving
chain targets and the four-byte chain stride, and sets every member's ARM64
subtype to zero. It reseals the final kernel and CoreCrypto text after all code
and pointer edits, then independently verifies those HMACs. Missing selected
references withhold the output candidate.

The loader checks both views of the collection and uses the unchanged
DarwinBoot C loading code. The one deferred permission exception is the
existing same-named `__DATA_CONST` case: a member with maximum/initial RW inside
a maximum/initial R aggregate. Other names, executable requests and wider
maximum permissions are rejected. This does not make the collection RWX.
Actual segment bytes and zero fill are checked again before QEMU starts. XNU
applies the encoded collection chains; the host loader does not apply them on
XNU's behalf.

The observer derives both the native entry and its actual first branch from
the input. It records the hardware breakpoint and single-step result. Optional
retained-provider watches inspect the real PRNG and once state without changing
the stopped instruction. Panic strings, varargs and saved exception state are
bounded reads; the only additional stack window is four KiB above the actual
stopped SP, with every GDB virtual read checked. Breakpoints are removed and the
guest is reaped. The input and adapter source identities are checked again.

## Original AMFI initialization and firmware policy

`--early-amfi` admits only the reviewed original 32-byte int wrapper at
`0xfffffe00092551ac`, which calls the complete 1452-byte void initializer at
`0xfffffe00092549f4`. The source image, both complete function extents and both
function hashes are checked. The void initializer cannot be used directly as
an int callback. No new conversion root is added by this option.

The existing native security-extension startup owner invokes this metadata
after successful real kmod startup and before `mac_late`. The original
initializer retains its once lock, AMFI and CoreEntitlements interface
registrations, original MAC policy registration, and actual error panics. The
ordinary Image4 nonce backend remains unsupported with status 8; the presence
of four entry points does not supply a PPL/TXM nonce implementation.

The synthetic `/chosen/amfi-only-platform-code` value is exactly four-byte
little-endian 1. Independent original-code review shows that this produces
`allow3rdParty=false`; consumers then disable local-signing initialization.
It is a restrictive firmware policy, not a claim that any supplied executable
has Apple platform authorization. No code-signing enforcement switch, trust
result or successful validation result is fabricated.

## APFS closure and four reviewed identities

Adding APFS expands the selected closure from 19 to 22 dependency identifiers:
APFS, AppleARMWatchdogTimer and AppleEffaceableStorage are the additional
components. Four exact missing imports were reviewed against complete original
functions, real call-site use, public native source and two named references:

| Original address | Actual native symbol | Distinction preserved |
| --- | --- | --- |
| `0xfffffe000aed453c` | `__get_commpage_priv_address` | Returns the writable kernel commpage address; it is neither the read-only address getter nor the capability bitmap itself. |
| `0xfffffe000af07580` | `_vnode_getparent` | Keeps parent authentication identity, hold/get-with-vid/drop behavior and failure handling. |
| `0xfffffe000b224480` | `_kauth_cred_ismember_gid` | Uses the target's real local-group scan with `CONFIG_EXT_RESOLVER` disabled. |
| `0xfffffe00070446a8` | `_PE_arm_debug_panic_hook` | Binds the actual DEVELOPMENT hook variable; the original RELEASE zero initializer is not copied over it. |

The source fixture now has 20 functions and four data identities. The fresh
APFS map reaches zero missing selected imports and the C loader accepts the
95,010,816-byte emitted collection. Existing reference-order and data-use
heuristics elsewhere in the map remain heuristics; zero missing imports does
not establish complete ABI correctness for every provider.

## Evidence and remaining qualification

See `docs/evidence/route-a-fileset-pipeline-20261129.json` for exact source,
map, image, loader, test and runtime identities, and
`docs/evidence/route-a-apfs-identities-20261129.json` for the independent four
identity review. The authored host fixtures cover absolute mapping, distinct
kernel/collection bases, instruction ownership, permission containment, chain
geometry, stale edits and rejection of unreviewed AMFI entry/source inputs.
No Apple instructions or private image payloads are included in those tests.

The full target ISA audit remains false. Ordinary pointer conversion does not
preserve PAC authentication. Original Apple launchd, dyld and shared-cache
assets have separate conversion and trust requirements; their existence does
not qualify them for ordinary execution. A future owned static test init must
still pass the real filesystem, signature, trust, `exec` and EL0 syscall paths.
The present receipts establish none of those later stages.
