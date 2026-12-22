# Ordinary collection emission, loading and execution

The public tools now reproduce the collection stages used by the Route A
continuation: prove and convert the selected retained providers, emit an ordinary
ARM64 `MH_FILESET`, materialize its RAM image through the existing DarwinBoot C
loader, and observe the real kernel in QEMU. Emission, loading, kernel execution,
filesystem mounting and userspace execution remain separate qualifications.

The recorded ordinary kernel executes retained CoreCrypto, Image4 and the
original AMFI initialization, returns from VM protection and trust-cache
initialization with the supplied cache input present, and enters `bsd_init`. The finalizer preserves
the existing contiguous-hint assertion and avoids remapping the native
kernel's already protected `__TEXT` without its hints. Actual page-table reads
verify the resulting permissions. The current observed BSD boundary is the
real IOKit wait for `IORTC`, before filesystem initialization. These records do
not establish an APFS root mount, an `exec`, Apple userspace, or TB371FC hardware
operation.

## Inputs and fixed source preparation

These tools consume an already built ordinary native kernel. They do not claim
to reconstruct that native build from the collection command. The measured
native includes the documented Image4/IOService ABI implementation, the larger
kernel stack and the retained CoreCrypto startup owner. The owner check examines
the actual native `OSKext::start` calls before emission and execution.

Use XnuPrelink revision `34c80648e10bb08c13c44502e165fab37342049f` with these
repository patches applied without fuzz:

1. `patches/xnuprelink-native-arm64-offset.patch`
2. `patches/xnuprelink-reference-vtable-identity.patch`
3. `patches/xnuprelink-fileset-reference-view.patch`
4. `patches/xnuprelink-entry-bti-identity.patch`
5. `patches/xnuprelink-route-a-reviewed-symbols.patch`

The order matters: the reference-view patch does not apply before the
vtable-identity patch.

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

## Native VM finalization and actual page-table readback

The minimal source change is `patches/xnu-fileset-prelink-finalize.patch`.
For a contained native `__TEXT` inside a fileset's aggregate `__PRELINK_TEXT`,
the finalizer tightens the prefix and suffix to RNX and leaves the already RNX
native pages unchanged. Ordinary and disjoint layouts retain their original
call. Overflow, containment and alignment use `release_assert`, so the boundary
computations still run when ordinary assertions are compiled or switched off.
The existing page-table assertion, other segment protections and TLB work are
unchanged.

`scripts/route_a_fileset_vm.py` applies the exact patch to a source overlay and
extracts the actual helper and actual assertion macros for its independent C
range oracle. All three assertion policies passed 19 named cases and 73,656
page-set scenarios with ASan and UBSan. See
`tests/route_a_fileset_vm/README.md` for the prepared-source input contract;
an ordinary unit-test run without that input explicitly skips this external
source test and does not count as its execution.

The isolated native rebuild consumes real compile and link recipes:

```sh
python3 scripts/build_route_a_vm_finalize.py \
  --compile-recipe ACTUAL_ARM_VM_INIT_OBJECT_JSON \
  --baseline-native PINNED_PRE_VM_ORDINARY_NATIVE \
  --filelist PRE_VM_NATIVE_FILELIST \
  --link-recipe PRE_VM_LINK_JSON \
  --link-environment RECORDED_NATIVE_COMMANDS_JSON \
  --output NEW_NATIVE_VM_DIRECTORY
```

Use `--stage-only` to inspect its exact source overlay and commands. The public
runner's staged compile arguments, link arguments, working directories and
filelist were compared with the successful native experiment, normalizing
only output paths. That comparison did not repeat the native build. The
experiment first reproduced every non-DWARF allocated section of the original
object, then compiled the one modified translation unit and linked the full
kernel. All 1,077 link inputs were unchanged. Seven compiler-local `__assert`
descriptor labels were renumbered, with their two family counts preserved;
all original external definitions and named code remained present. The
initial over-strict local-label failure receipt is retained.

Pass `--observe-vm-finalize` to the fileset probe for the real entry/return
observation. The return breakpoint comes from the actual entry LR and must
lie in native executable code. The observer resolves each root/global address
from the new candidate and verifies the actual eight-entry `ptov_table` and
eight-bit L1 index contract. Bounded GDB reads follow observed page-table
descriptors through observed physical apertures; they do not assume that
dynamic virtual memory is a linear image mapping.

Boot031 read every aggregate page before and after the real return: all 3,544
pages were RNX, all 412 native page descriptors and levels were unchanged, and
400 initially hinted native pages retained their exact descriptors. This is
runtime evidence in addition to the host range oracle. The kernel continued
beyond the former assertion; its later wait is a separate boundary.

## Explicit RAMDisk and trust-cache inputs

The fileset probe accepts `--ramdisk OWNED_ROOT_RAW` and
`--trust-cache OWNER_TRUST_CACHE_CONTAINER`. Each regular file is hashed before
and after execution. The synthetic `/chosen/memory-map` contains the exact
`<QQ physical_address, logical_byte_length>` descriptors. Their sequential
reservations are aligned to 16 KiB, remain inside the conservative initial
mapping, and extend `topOfKernelData` past every payload. RAMDisk size must be a
multiple of the native 4 KiB device page. The kernel performs its own filesystem
and trust-cache validation; the observer does not rewrite either payload or
interpret an opaque file as a successful validation result.

The measured test inputs were a 64 MiB owned APFS volume and a trust-cache
container with the unchanged original 24A446 Static module first and the
single owned Engineering module second. The actual DEVELOPMENT native permits
the Engineering module category. The owned init is ordinary static ARM64 with
`LC_UNIXTHREAD`, a real ad-hoc SHA-256 CodeDirectory, platform flag zero, and
no dyld or shared-cache dependency. Its filesystem round trip and page hashes
were checked before use. None of those host checks substitutes for AMFI's
actual acceptance of that executable or its execution as PID 1.

Boot032 and Boot033 observed the trust-cache initialization functions return
and subsequently reached `bsd_init`. Boot033 observed the real MAC-policy and
buffer initialization return, then the `IOKitInitializeTime` call into
`waitForService` with a 30,000,000,000 ns timeout. The pinned source and actual
call site identify `resourceMatching("IORTC")`. The sampled idle-thread stack
does not mean that BSD failed, and 43 host seconds do not establish 30 elapsed
guest seconds. No IORTC service, successful clock read, APFS mount or user
process is fabricated to move past that wait.

A separate thread-call worker was observed waiting indefinitely for
`IONameMatch: "sep-endpoint,scrd"` in retained AMFI. Its name-matching and wait
imports were independently resolved through the actual candidate's chained
fixups. That asynchronous wait is distinct from the BSD thread's IORTC wait;
these observations do not require or justify publishing an empty SEP service.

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

XnuPrelink places native `__TEXT` in a hole of the source collection's
`__PRELINK_TEXT`, between retained kexts that keep their original addresses.
When no hole is large enough, `route_a_fileset_gap.py` opens the smallest
16 KiB-aligned gap at the start of `__PRELINK_TEXT`, after rebasing and before
layout. XNU locates the root header at the link address, so the header stays.
Everything after it moves up by the gap, and the distances between retained
members do not change, so no instruction changes. Only these move: load-command
addresses and file offsets, symbol values, format-8 chain targets and segment
offsets, `kmod_info.address`, and prelink dictionary addresses. A dictionary
integer that names a collection address under any other key is refused. So is
a collection that is not flat, one whose `__PRELINK_TEXT` carries chains, and
one with native provider imports, whose contracts are bound to unmoved
addresses. Every chain site must read back at its moved address with its moved
target, in both readers. Collections with room are emitted as before. The
report records the gap as `prelink_text_gap`.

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
The present receipts establish none of those later stages. Exact native,
collection, runtime and payload identities for the VM/BSD progress are in
`docs/evidence/route-a-vm-finalization-20261129.json`; the separate host helper
receipt is `docs/evidence/route-a-fileset-vm-host-20261129.json`.
